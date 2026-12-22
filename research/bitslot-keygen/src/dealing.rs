use super::{
    Error, Fault,
    coin::{Chain, Coin, Request, Stage},
    proof::*,
    wire::*,
};
use pqtr_core::{Hash, sig::SigningKey};
use pqtr_mpc::{
    ext::{Ext as K, dot_ext},
    field::F,
    sharing::parties,
};

pub struct Accepted {
    pub id: usize,
    pub polynomial: Vec<Row>,
    pub first: Deal,
    pub inbox: Vec<Row>,
}

pub struct Round<'a> {
    pub p: Params,
    pub board: &'a mut Board,
    pub keys: &'a [SigningKey],
    pub faults: &'a [Fault],
    pub complaints: usize,
    pub repairs: usize,
}

// Packet delivery and the subsequent public request/response round. A
// missing private delivery alone is never public evidence of misconduct.
impl Round<'_> {
    fn deliver(&mut self, d: usize, kind: Kind, deal: &Deal) -> Option<Vec<Row>> {
        let mut inbox = vec![];
        for (v, packet) in deal.packets.iter().enumerate() {
            let lost = self.faults.contains(&Fault::Lost(d, v, kind));
            let open = |b: &[u8]| read(self.p, kind, d, v, &deal.root, b);
            let row = if let Some(row) = open(if lost { &[] } else { packet }) {
                row
            } else {
                let mut request = vec![kind as u8];
                request.extend((d as u16).to_le_bytes());
                let request = self.board.post(Kind::Missing, v, &self.keys[v], request);
                let mut reply = request.body.clone();
                reply.extend((v as u16).to_le_bytes());
                reply.extend(packet);
                if self.faults.contains(&Fault::BadRepair(d, v)) {
                    reply[5] ^= 1
                }
                let response = self.board.post(Kind::Repair, d, &self.keys[d], reply);
                self.repairs += 1;
                open(&response.body[5..])?
            };
            inbox.push(row);
        }
        Some(inbox)
    }

    pub fn qualify<C: FnMut(Request) -> Coin>(
        &mut self,
        chain: &mut Chain<C>,
    ) -> Result<(Vec<Accepted>, Hash), Error> {
        let p = self.p;
        let mut dealers = vec![];
        for d in 0..p.n {
            let mut polynomial = deal(p);
            if self.faults.contains(&Fault::NonBit(d)) {
                polynomial[0].bits[0] = F(2);
            }
            let mut rows: Vec<_> = parties(p.n)
                .into_iter()
                .map(|x| evaluate(&polynomial, x))
                .collect();
            for (v, row) in rows.iter_mut().enumerate() {
                if self.faults.contains(&Fault::OffRow(d, v)) {
                    row.bits[0] = row.bits[0] + F(1);
                }
            }
            let first = commit(self.board, Kind::Bits, d, &self.keys[d], rows);
            if let Some(inbox) = self.deliver(d, Kind::Bits, &first) {
                dealers.push(Accepted {
                    id: d,
                    polynomial,
                    first,
                    inbox,
                });
            }
        }
        let seed = chain.draw(Stage::Bits, dealers.iter().map(|d| &d.first.root.signature))?;
        let rho = K::sample_shake(b"bitslot/rho", &[&seed], p.l);
        let mut proofs = vec![];
        for dealer in dealers {
            let d = dealer.id;
            let h = quotient(p, &dealer.polynomial[0], &rho);
            let rows = parties(p.n).into_iter().map(|x| evaluate(&h, x)).collect();
            let second = commit(self.board, Kind::Quotient, d, &self.keys[d], rows);
            if let Some(inbox) = self.deliver(d, Kind::Quotient, &second) {
                proofs.push((dealer, h, second, inbox));
            }
        }
        let seed = chain.draw(Stage::Quotient, proofs.iter().map(|t| &t.2.root.signature))?;
        let ch = Challenge::new(&seed);
        let mut pending = vec![];
        for (dealer, h, second, inbox) in proofs {
            let d = dealer.id;
            let answers: Vec<_> = dealer
                .polynomial
                .iter()
                .zip(&h)
                .map(|(b, h)| ch.answers(b, h))
                .collect();
            let post = self
                .board
                .post(Kind::Answers, d, &self.keys[d], encode(&answers[0]));
            pending.push((dealer, second, inbox, answers, post));
        }
        let seed = chain.draw(Stage::Answers, pending.iter().map(|t| &t.4.signature))?;
        let beta = K::sample_shake(b"bitslot/beta", &[&seed], p.l + 1);
        let mut qualified = vec![];
        let mut records = vec![];
        for (dealer, second, inbox, answers, post) in pending {
            let d = dealer.id;
            let mut poly: Vec<_> = answers.iter().map(|y| dot_ext(&beta, y)).collect();
            if self.faults.contains(&Fault::Constant(d)) {
                poly[0] = poly[0] + K::ONE
            }
            let signed = self
                .board
                .post(Kind::Combined, d, &self.keys[d], encode(&poly));
            let Some(a) = decode(&post.body, p.l + 1) else {
                continue;
            };
            let Some(poly) = decode(&signed.body, p.k()) else {
                continue;
            };
            if !ch.identity(&rho, &a) || poly[0] != dot_ext(&beta, &a) {
                continue;
            }
            let mut rejected = false;
            for (v, (b, h)) in dealer.inbox.iter().zip(&inbox).enumerate() {
                let mismatch = |b: &Row, h: &Row| {
                    dot_ext(&beta, &ch.answers(b, h)) != at(&poly, F(v as u16 + 1))
                };
                let forged = self.faults.contains(&Fault::ForgeComplaint(d, v));
                if mismatch(b, h) || forged || self.faults.contains(&Fault::FalseComplaint(d, v)) {
                    let mut body = (d as u16).to_le_bytes().to_vec();
                    body.extend(&dealer.first.packets[v]);
                    body.extend(&second.packets[v]);
                    if forged {
                        body[2] ^= 1;
                    }
                    let complaint = self.board.post(Kind::Complaint, v, &self.keys[v], body);
                    self.complaints += 1;
                    if uphold(
                        p,
                        self.board,
                        d,
                        v,
                        &dealer.first.root,
                        &second.root,
                        &complaint,
                        mismatch,
                    ) {
                        rejected = true;
                        break;
                    }
                }
            }
            if !rejected {
                records.push(signed.signature);
                qualified.push(dealer);
            }
        }
        if qualified.len() < p.n - p.f {
            return Err(Error::TooFew);
        }
        let seed = chain.draw(Stage::Qualified, records)?;
        Ok((qualified, seed))
    }
}

/// Recompute the receiver check from the public evidence only. The two
/// roots have already passed signature verification on chain admission.
fn uphold(
    p: Params,
    board: &Board,
    d: usize,
    v: usize,
    first: &Signed,
    second: &Signed,
    msg: &Signed,
    mismatch: impl Fn(&Row, &Row) -> bool,
) -> bool {
    if !board.authentic(Kind::Complaint, v, msg) {
        return false;
    }
    let Some(body) = msg.body.strip_prefix(&(d as u16).to_le_bytes()) else {
        return false;
    };
    let Some((b, h)) = body.split_at_checked(size(p, Kind::Bits)) else {
        return false;
    };
    let Some(b) = read(p, Kind::Bits, d, v, first, b) else {
        return false;
    };
    let Some(h) = read(p, Kind::Quotient, d, v, second, h) else {
        return false;
    };
    mismatch(&b, &h)
}

#[test]
fn bitslot_complaint_evidence() {
    let p = Params::new(16);
    let (mut board, keys) = crate::setup(p.n);
    let b = deal(p);
    let h = quotient(p, &b[0], &vec![K::ONE; p.l]);
    let packets = |rows: &[Row]| {
        parties(p.n)
            .into_iter()
            .map(|x| evaluate(rows, x))
            .collect()
    };
    let first = commit(&mut board, Kind::Bits, 1, &keys[1], packets(&b));
    let second = commit(&mut board, Kind::Quotient, 1, &keys[1], packets(&h));
    let mut body = 1u16.to_le_bytes().to_vec();
    body.extend(&first.packets[2]);
    body.extend(&second.packets[2]);
    let sign = |b| board.sign(Kind::Complaint, 2, &keys[2], b);
    let valid = |m: &Signed| uphold(p, &board, 1, 2, &first.root, &second.root, m, |_, _| true);
    let mut m = sign(body.clone());
    assert!(valid(&m));
    m.signature[0] ^= 1;
    assert!(!valid(&m));
    for offset in [0, 2, 2 + size(p, Kind::Bits)] {
        let mut bad = body.clone();
        bad[offset] ^= 1;
        assert!(!valid(&sign(bad)));
    }
    assert!(!valid(&sign(vec![1, 0])));
}
