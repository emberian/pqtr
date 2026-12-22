use super::{
    Error, Fault,
    coin::{Chain, Coin, Request, Stage},
    proof::*,
    wire::*,
};
use pqtr_core::Hash;
use pqtr_mpc::{
    ext::{Ext as K, dot_ext},
    field::F,
};
use std::collections::{BTreeMap, BTreeSet};

pub struct Accepted {
    pub id: usize,
    pub polynomial: Vec<Row>,
    pub first: Deal,
    pub inbox: Vec<Row>,
}
pub struct Round<'a> {
    pub p: Params,
    pub board: &'a mut Board,
    pub faults: &'a [Fault],
    pub complaints: usize,
    pub repairs: usize,
}

impl Round<'_> {
    // One request round, then one repair round. A relayed packet still
    // has to open under the statement of the ORIGINAL dealing round.
    async fn deliver(
        &mut self,
        kind: Kind,
        deals: &BTreeMap<usize, Deal>,
    ) -> BTreeMap<usize, Vec<Row>> {
        let (request, reply) = match kind {
            Kind::Bits => (Kind::MissingBits, Kind::RepairBits),
            Kind::Quotient => (Kind::MissingQuotient, Kind::RepairQuotient),
            _ => unreachable!(),
        };
        let mut requests = vec![];
        let mut inboxes = BTreeMap::new();
        for (&d, deal) in deals {
            let mut rows = Vec::new();
            for (v, packet) in deal.packets.iter().enumerate() {
                let lost = self.faults.contains(&Fault::Lost(d, v, kind));
                let row = if lost {
                    None
                } else {
                    read(self.p, kind, d, v, self.board, packet)
                };
                if row.is_none() {
                    requests.push((v, (d as u16).to_le_bytes().to_vec()));
                }
                rows.push(row);
            }
            inboxes.insert(d, rows);
        }
        let mut repairs = vec![];
        for (v, msg) in self.board.notices(request, requests).await {
            let Ok(id) = msg.body.try_into() else {
                continue;
            };
            let d = u16::from_le_bytes(id) as usize;
            let Some(deal) = deals.get(&d) else { continue };
            let mut body = (v as u16).to_le_bytes().to_vec();
            body.extend(deal.packets[v].encode());
            if self.faults.contains(&Fault::BadRepair(d, v)) {
                body[2] ^= 1
            }
            repairs.push((d, body));
        }
        for (d, msg) in self.board.notices(reply, repairs).await {
            self.repairs += 1;
            let Some((id, packet)) = msg.body.split_first_chunk::<2>() else {
                continue;
            };
            let v = u16::from_le_bytes(*id) as usize;
            if let Some(row) = inboxes.get_mut(&d).and_then(|rows| rows.get_mut(v))
                && row.is_none()
                && let Some(relayed) = Message::decode(packet, size(self.p, kind, d, v))
            {
                *row = read(self.p, kind, d, v, self.board, &relayed);
            }
        }
        inboxes
            .into_iter()
            .filter_map(|(d, rows)| Some((d, rows.into_iter().collect::<Option<_>>()?)))
            .collect()
    }

    pub async fn qualify<C: FnMut(Request) -> Coin>(
        &mut self,
        chain: &mut Chain<C>,
    ) -> Result<(Vec<Accepted>, Hash), Error> {
        let p = self.p;
        let mut polynomials = BTreeMap::new();
        let mut dealt = vec![];
        for d in 0..p.n {
            let mut polynomial = deal(p);
            if self.faults.contains(&Fault::NonBit(d)) {
                polynomial[0].bits[0] = F(2);
            }
            let (polynomial, mut rows) =
                crate::seeded::share(p, d, Kind::Bits, polynomial.remove(0));
            for (v, row) in rows.iter_mut().enumerate() {
                if self.faults.contains(&Fault::OffRow(d, v)) {
                    if crate::seeded::free(p, d, v) {
                        row[0] ^= 1;
                    } else {
                        let x = (u16::from_le_bytes([row[0], row[1]]) & 4095) % 3329;
                        let y = (x + 1) % 3329;
                        row[0] = y as u8;
                        row[1] = (row[1] & 240) | (y >> 8) as u8;
                    }
                }
            }
            dealt.push((d, rows));
            polynomials.insert(d, polynomial);
        }
        let mut first = self.board.deal(Kind::Bits, dealt).await;
        let mut inboxes = self.deliver(Kind::Bits, &first).await;
        let seed = chain.draw(
            Stage::Bits,
            inboxes.keys().map(|&d| self.board.record(Kind::Bits, d)),
        )?;
        let rho = K::sample_shake(b"bitslot/rho", &[&seed], p.l);
        let mut quotients = BTreeMap::new();
        let mut dealt = vec![];
        for &d in inboxes.keys() {
            let mut h = quotient(p, &polynomials[&d][0], &rho);
            let (h, rows) = crate::seeded::share(p, d, Kind::Quotient, h.remove(0));
            dealt.push((d, rows));
            quotients.insert(d, h);
        }
        let second = self.board.deal(Kind::Quotient, dealt).await;
        let proofs = self.deliver(Kind::Quotient, &second).await;
        let seed = chain.draw(
            Stage::Quotient,
            proofs.keys().map(|&d| self.board.record(Kind::Quotient, d)),
        )?;
        let ch = Challenge::new(p.m, &seed);
        let mut pending = vec![];
        let mut bodies = vec![];
        for (d, inbox) in proofs {
            let answers: Vec<_> = polynomials[&d]
                .iter()
                .zip(&quotients[&d])
                .map(|(b, h)| ch.answers(b, h))
                .collect();
            bodies.push((d, encode(&answers[0])));
            pending.push((d, inbox, answers));
        }
        let posts = self.board.posts(Kind::Answers, bodies).await;
        fn answered(board: &Board, d: usize, post: &Message) -> bool {
            board.readable(Kind::Answers, d, PUBLIC, post)
        }
        let seed = chain.draw(
            Stage::Answers,
            pending
                .iter()
                .zip(&posts)
                .filter(|(t, post)| answered(self.board, t.0, post))
                .map(|(t, _)| self.board.record(Kind::Answers, t.0)),
        )?;
        let beta = K::sample_shake(b"bitslot/beta", &[&seed], p.l + 1);
        let mut bodies = vec![];
        for (d, _, answers) in &pending {
            let mut poly: Vec<_> = answers.iter().map(|y| dot_ext(&beta, y)).collect();
            crate::seeded::coefficients(p, *d, &mut poly);
            if self.faults.contains(&Fault::Constant(*d)) {
                poly[0] = poly[0] + K::ONE
            }
            bodies.push((*d, encode(&poly)));
        }
        let combined = self.board.posts(Kind::Combined, bodies).await;
        let mut polys = BTreeMap::new();
        let mut complaints = vec![];
        for (((d, inbox, _), post), signed) in pending.into_iter().zip(posts).zip(combined) {
            if !answered(self.board, d, &post)
                || !self.board.readable(Kind::Combined, d, PUBLIC, &signed)
            {
                continue;
            }
            let Some(a) = decode(&post.body, p.l + 1) else {
                continue;
            };
            let Some(poly) = decode(&signed.body, p.k()) else {
                continue;
            };
            if !ch.identity(&rho, &a) || poly[0] != dot_ext(&beta, &a) {
                continue;
            }
            for (v, (b, h)) in inboxes[&d].iter().zip(&inbox).enumerate() {
                let mismatch = |b: &Row, h: &Row| {
                    dot_ext(&beta, &ch.answers(b, h)) != at(&poly, F(v as u16 + 1))
                };
                let forged = self.faults.contains(&Fault::ForgeComplaint(d, v));
                if mismatch(b, h) || forged || self.faults.contains(&Fault::FalseComplaint(d, v)) {
                    let mut body = (d as u16).to_le_bytes().to_vec();
                    body.extend(first[&d].packets[v].encode());
                    body.extend(second[&d].packets[v].encode());
                    if forged {
                        body[2] ^= 1;
                    }
                    complaints.push((v, body));
                }
            }
            polys.insert(d, poly);
        }
        let mut rejected = BTreeSet::new();
        self.complaints += complaints.len();
        for (v, msg) in self.board.notices(Kind::Complaint, complaints).await {
            let Some(id) = msg.body.first_chunk::<2>() else {
                continue;
            };
            let d = u16::from_le_bytes(*id) as usize;
            let Some(poly) = polys.get(&d) else { continue };
            if uphold(p, self.board, d, v, &msg, |b, h| {
                dot_ext(&beta, &ch.answers(b, h)) != at(poly, F(v as u16 + 1))
            }) {
                rejected.insert(d);
            }
        }
        let mut qualified = vec![];
        for d in polys.into_keys().filter(|d| !rejected.contains(d)) {
            qualified.push(Accepted {
                id: d,
                polynomial: polynomials.remove(&d).unwrap(),
                first: first.remove(&d).unwrap(),
                inbox: inboxes.remove(&d).unwrap(),
            });
        }
        if qualified.len() < p.n - p.f {
            return Err(Error::TooFew);
        }
        let seed = chain.draw(
            Stage::Qualified,
            qualified
                .iter()
                .map(|a| self.board.record(Kind::Combined, a.id)),
        )?;
        Ok((qualified, seed))
    }
}

fn uphold(
    p: Params,
    board: &Board,
    d: usize,
    v: usize,
    msg: &Message,
    mismatch: impl Fn(&Row, &Row) -> bool,
) -> bool {
    if !board.readable(Kind::Complaint, v, PUBLIC, msg) {
        return false;
    }
    let Some(mut body) = msg.body.strip_prefix(&(d as u16).to_le_bytes()) else {
        return false;
    };
    let Some(b) = Message::take(&mut body, size(p, Kind::Bits, d, v)) else {
        return false;
    };
    let Some(h) = Message::decode(body, size(p, Kind::Quotient, d, v)) else {
        return false;
    };
    let Some(b) = read(p, Kind::Bits, d, v, board, &b) else {
        return false;
    };
    let Some(h) = read(p, Kind::Quotient, d, v, board, &h) else {
        return false;
    };
    mismatch(&b, &h)
}

#[test]
fn bitslot_complaint_evidence() {
    let p = Params::new(16);
    let mut board = crate::setup(p.n);
    let net = board.net.clone();
    let b = deal(p);
    let h = quotient(p, &b[0], &vec![K::ONE; p.l]);
    let rows = crate::seeded::share(p, 1, Kind::Bits, b[0].clone()).1;
    let first = block(&net, board.deal(Kind::Bits, vec![(1, rows)]));
    let rows = crate::seeded::share(p, 1, Kind::Quotient, h[0].clone()).1;
    let second = block(&net, board.deal(Kind::Quotient, vec![(1, rows)]));
    let (first, second) = (&first[&1].packets[2], &second[&1].packets[2]);
    let mut body = 1u16.to_le_bytes().to_vec();
    body.extend(first.encode());
    body.extend(second.encode());
    let mut notices = vec![(2, body.clone())];
    for offset in [0, 2, 2 + first.encode().len()] {
        let mut bad = body.clone();
        bad[offset] ^= 1;
        notices.push((2, bad));
    }
    notices.push((2, vec![1, 0]));
    let mut long = body.clone();
    long.push(0);
    notices.push((2, long));
    // The two packets in the wrong order: each opens, neither in its place.
    let mut swapped = 1u16.to_le_bytes().to_vec();
    swapped.extend(second.encode());
    swapped.extend(first.encode());
    notices.push((2, swapped));
    let msgs = block(&net, board.notices(Kind::Complaint, notices));
    let valid = |m: &Message| uphold(p, &board, 1, 2, m, |_, _| true);
    assert_eq!(msgs.len(), 7);
    assert!(valid(&msgs[0].1));
    assert!(!uphold(p, &board, 1, 2, &msgs[0].1, |_, _| false));
    let mut m = msgs[0].1.clone();
    m.opening.leaf.siblings[0][0] ^= 1;
    assert!(!valid(&m));
    assert!(msgs[1..].iter().all(|(_, m)| !valid(m)));
}
