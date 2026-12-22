//! Each dealer publishes a degree-2f polynomial for a random projection
//! of its own contribution plus an independent shared blind. Receivers
//! check these against their signed-root packets before opening anything.
//! Only the sum of the blinds is revealed. A wrong t post is attributable
//! even when its sender committed to that wrong value from the start.
use super::{
    Error, Fault,
    coin::*,
    dealing::{Accepted, Round},
    key::{Assignment, reconstruct},
    proof::*,
    wire::*,
};
use pqtr_core::{Hash, keccak};
use pqtr_mpc::{
    ext::{EXT_BYTES, Ext as K},
    field::F,
    ring,
    sharing::dot_base_ext,
};

fn digest(body: &[u8]) -> Hash {
    keccak(&[b"bitslot/t", body])
}

fn opening(t: &[F], blind: K) -> Vec<u8> {
    let mut body = fresh().to_vec();
    body.extend(blind.encode());
    body.extend(fields(t));
    body
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Ignore,
    Blame,
    Valid(Vec<F>),
}

// Inputs are finalized signed posts and the public fingerprint, never
// private inboxes, dealer coefficients, or a list of faulty validators.
fn judge(board: &Board, v: usize, commit: &Signed, post: &Signed, r: &[K], expected: K) -> Verdict {
    if !board.authentic(Kind::Open, v, post) || !board.authentic(Kind::Commit, v, commit) {
        return Verdict::Ignore;
    }
    let b = &post.body;
    if digest(b).as_slice() != commit.body || b.len() != 32 + EXT_BYTES + 1152 {
        return Verdict::Blame;
    }
    let Some(blind) = K::decode(b[32..32 + EXT_BYTES].try_into().unwrap()) else {
        return Verdict::Blame;
    };
    let mut t = vec![F(0); 768];
    if !ring::decode_canonical(&b[32 + EXT_BYTES..], &mut t) {
        return Verdict::Blame;
    }
    if blind + dot_base_ext(&t, r) != expected {
        return Verdict::Blame;
    }
    Verdict::Valid(t)
}

impl Round<'_> {
    fn projections(
        &mut self,
        dealers: &[Accepted],
        a: &Assignment,
        r: &[K],
    ) -> Result<Vec<K>, Error> {
        let dual = a.dual(r);
        let mut total = vec![K::ZERO; self.p.k()];
        total[0] = dual.iter().fold(K::ZERO, |s, &w| s - w.scale(F(4)));
        for (j, dealer) in dealers.iter().enumerate() {
            let d = dealer.id;
            let mut poly: Vec<_> = dealer
                .polynomial
                .iter()
                .enumerate()
                .map(|(i, row)| a.projected(j, row, i == 0, &dual))
                .collect();
            if self.faults.contains(&Fault::BadTag(d)) {
                poly[0] = poly[0] + K::ONE;
            }
            let msg = self
                .board
                .post(Kind::Projection, d, &self.keys[d], encode(&poly));
            let poly = decode(&msg.body, self.p.k()).ok_or(Error::BadProjection(d))?;
            for (v, row) in dealer.inbox.iter().enumerate() {
                let mismatch =
                    |b: &Row| a.projected(j, b, true, &dual) != at(&poly, F(v as u16 + 1));
                let forged = self.faults.contains(&Fault::ForgeTagComplaint(d, v));
                if mismatch(row) || forged || self.faults.contains(&Fault::FalseTagComplaint(d, v))
                {
                    let mut body = (d as u16).to_le_bytes().to_vec();
                    body.extend(&dealer.first.packets[v]);
                    if forged {
                        body[34] ^= 1;
                    }
                    let complaint =
                        self.board
                            .post(Kind::ProjectionComplaint, v, &self.keys[v], body);
                    let evidence = complaint
                        .body
                        .strip_prefix(&(d as u16).to_le_bytes())
                        .and_then(|b| read(self.p, Kind::Bits, d, v, &dealer.first.root, b));
                    if evidence.as_ref().is_some_and(mismatch) {
                        return Err(Error::BadProjection(d));
                    }
                }
            }
            for (s, y) in total.iter_mut().zip(poly) {
                *s = *s + y;
            }
        }
        Ok(total)
    }

    pub fn open<C: FnMut(Request) -> Coin>(
        &mut self,
        chain: &mut Chain<C>,
        dealers: &[Accepted],
        seed: Hash,
    ) -> Result<super::Output, Error> {
        let a = Assignment::new(dealers.len(), seed);
        let mut shares = vec![];
        let mut pending = vec![];
        for v in 0..self.p.n {
            let (s, mut t, blind) = a.local(dealers.iter().map(|d| &d.inbox[v]));
            shares.push(s);
            if self.faults.contains(&Fault::CommittedWrong(v)) {
                t[0] = t[0] + F(1);
            }
            let mut body = opening(&t, blind);
            let commit = self
                .board
                .post(Kind::Commit, v, &self.keys[v], digest(&body).to_vec());
            if self.faults.contains(&Fault::Wrong(v)) {
                body[32 + EXT_BYTES] ^= 1;
            }
            pending.push((commit, body));
        }
        let coin = chain.draw(Stage::CommittedT, pending.iter().map(|t| &t.0.signature))?;
        let r = K::sample_shake(b"bitslot/project", &[&coin], 768);
        let total = self.projections(dealers, &a, &r)?;
        let mut valid = vec![];
        let mut blamed = vec![];
        for (v, (commit, body)) in pending.into_iter().enumerate() {
            let mut post = self.board.post(Kind::Open, v, &self.keys[v], body);
            if self.faults.contains(&Fault::Forged(v)) {
                post.body[0] ^= 1;
            }
            match judge(
                self.board,
                v,
                &commit,
                &post,
                &r,
                at(&total, F(v as u16 + 1)),
            ) {
                Verdict::Ignore => (),
                Verdict::Blame => blamed.push(v),
                Verdict::Valid(t) => valid.push((v, t)),
            }
        }
        let t = reconstruct(self.p.k(), &valid)?;
        let mut ek = [0; 1184];
        ring::encode(&t, &mut ek[..1152]);
        ek[1152..].copy_from_slice(&a.rho);
        let rejected = (0..self.p.n)
            .filter(|v| !dealers.iter().any(|d| d.id == *v))
            .collect();
        Ok(super::Output {
            ek,
            shares,
            rejected,
            blamed,
            bytes: super::Bytes {
                posted: self.board.public,
                private: self.board.private[0],
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bitslot_judgment() {
        let (board, keys) = crate::setup(16);
        let r = vec![K::ONE; 768];
        for v in 0..16 {
            let sign = |kind, b| board.sign(kind, v, &keys[v], b);
            let good = opening(&[F(0); 768], K::ZERO);
            let commit = sign(Kind::Commit, digest(&good).to_vec());
            let post = sign(Kind::Open, good.clone());
            let decide = |c: &Signed, b: &Signed| judge(&board, v, c, b, &r, K::ZERO);
            assert_eq!(decide(&commit, &post), Verdict::Valid(vec![F(0); 768]));
            let mut forged = commit.clone();
            forged.body[0] ^= 1;
            assert_eq!(decide(&forged, &post), Verdict::Ignore);
            let mut forged = post.clone();
            forged.body[0] ^= 1;
            assert_eq!(decide(&commit, &forged), Verdict::Ignore);
            let mut changed = good.clone();
            changed[0] ^= 1; // only the salt changed: projection still matches
            assert_eq!(decide(&commit, &sign(Kind::Open, changed)), Verdict::Blame);
            let mut wrong = good.clone();
            wrong[32 + EXT_BYTES] = 1;
            let mut bad_blind = good.clone();
            bad_blind[32..34].fill(255);
            let mut bad_t = good.clone();
            bad_t[32 + EXT_BYTES..34 + EXT_BYTES].fill(255);
            let mut long = good.clone();
            long.push(0);
            for body in [wrong, bad_blind, bad_t, long, vec![]] {
                let c = sign(Kind::Commit, digest(&body).to_vec());
                assert_eq!(decide(&c, &sign(Kind::Open, body)), Verdict::Blame);
            }
        }
    }
}
