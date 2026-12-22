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
use std::collections::BTreeMap;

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
fn judge(
    board: &Board,
    v: usize,
    commit: &Message,
    posts: &[&Message],
    r: &[K],
    expected: K,
) -> Verdict {
    let authentic = match posts {
        [post] => board.readable(Kind::Open, v, PUBLIC, post),
        parts => {
            parts.len() == board.private.len()
                && parts
                    .iter()
                    .enumerate()
                    .all(|(i, msg)| board.readable(Kind::Slice, v, i, msg))
        }
    };
    if !authentic || !board.readable(Kind::Commit, v, PUBLIC, commit) {
        return Verdict::Ignore;
    }
    let body: Vec<u8> = posts.iter().flat_map(|m| m.body.iter().copied()).collect();
    let b = &body;
    if digest(b).as_slice() != commit.body || b.len() != 32 + EXT_BYTES + r.len() * 3 / 2 {
        return Verdict::Blame;
    }
    let Some(blind) = K::decode(b[32..32 + EXT_BYTES].try_into().unwrap()) else {
        return Verdict::Blame;
    };
    let mut t = vec![F(0); r.len()];
    if !ring::decode_canonical(&b[32 + EXT_BYTES..], &mut t) {
        return Verdict::Blame;
    }
    if blind + dot_base_ext(&t, r) != expected {
        return Verdict::Blame;
    }
    Verdict::Valid(t)
}

impl Round<'_> {
    async fn projections(
        &mut self,
        dealers: &[Accepted],
        a: &Assignment,
        r: &[K],
    ) -> Result<Vec<K>, Error> {
        let dual = a.dual(r);
        let mut total = vec![K::ZERO; self.p.k()];
        total[0] = dual.iter().fold(K::ZERO, |s, &w| s - w.scale(F(4)));
        let mut bodies = vec![];
        for (j, dealer) in dealers.iter().enumerate() {
            let d = dealer.id;
            let Some(polynomial) = &dealer.polynomial else {
                continue;
            };
            let mut poly: Vec<_> = polynomial
                .iter()
                .map(|row| a.projected(j, row, true, &dual))
                .collect();
            crate::seeded::coefficients(self.p, d, &mut poly);
            if self.faults.contains(&Fault::BadTag(d)) {
                poly[0] = poly[0] + K::ONE;
            }
            bodies.push((d, encode(&poly)));
        }
        let posts = self.board.posts(Kind::Projection, bodies).await;
        let mut complaints = vec![];
        let mut published = vec![];
        for (j, dealer) in dealers.iter().enumerate() {
            let d = dealer.id;
            let msg = posts.get(&d).ok_or(Error::BadProjection(d))?;
            if !self.board.readable(Kind::Projection, d, PUBLIC, msg) {
                return Err(Error::BadProjection(d));
            }
            let poly = decode(&msg.body, self.p.k()).ok_or(Error::BadProjection(d))?;
            for (&v, row) in &dealer.inbox {
                let mismatch =
                    |b: &Row| a.projected(j, b, true, &dual) != at(&poly, F(v as u16 + 1));
                let forged = self.faults.contains(&Fault::ForgeTagComplaint(d, v));
                if mismatch(row) || forged || self.faults.contains(&Fault::FalseTagComplaint(d, v))
                {
                    let mut body = (d as u16).to_le_bytes().to_vec();
                    body.extend(dealer.first.packets[&v].encode());
                    if forged {
                        body[2] ^= 1;
                    }
                    complaints.push((v, body));
                }
            }
            for (s, &y) in total.iter_mut().zip(&poly) {
                *s = *s + y;
            }
            published.push(poly);
        }
        let complaints = self.board.notices(Kind::ProjectionComplaint, complaints);
        for (v, msg) in complaints.await {
            let Some((id, b)) = msg.body.split_first_chunk::<2>() else {
                continue;
            };
            let d = u16::from_le_bytes(*id) as usize;
            let Ok(j) = dealers.binary_search_by_key(&d, |a| a.id) else {
                continue;
            };
            let evidence = Message::decode(b, size(self.p, Kind::Bits, d, v))
                .and_then(|m| read(self.p, Kind::Bits, d, v, self.board, &m));
            let mismatch =
                |row: &Row| a.projected(j, row, true, &dual) != at(&published[j], F(v as u16 + 1));
            if evidence.as_ref().is_some_and(mismatch) {
                return Err(Error::BadProjection(d));
            }
        }
        Ok(total)
    }

    /// One round in which every validator posts the slices it sent, each
    /// with what opens it under the statement of the round it was sent in:
    /// it cannot show others than it sent. The receivers could show them
    /// too, but one that keeps silent would leave every opening incomplete.
    async fn relay(
        &mut self,
        posts: BTreeMap<usize, BTreeMap<usize, Message>>,
    ) -> BTreeMap<usize, BTreeMap<usize, Message>> {
        let mut bodies = vec![];
        for v in self.board.here() {
            let mut body = vec![];
            for (i, m) in posts.get(&v).into_iter().flatten() {
                body.extend((*i as u16).to_le_bytes());
                body.extend((m.body.len() as u32).to_le_bytes());
                body.extend(m.encode());
            }
            bodies.push((v, body));
        }
        let mut result = BTreeMap::new();
        for (v, msg) in self.board.posts(Kind::Relay, bodies).await {
            if !self.board.readable(Kind::Relay, v, PUBLIC, &msg) {
                continue;
            }
            let mut slices = BTreeMap::new();
            let mut rest = &msg.body[..];
            while let Some((id, tail)) = rest.split_first_chunk::<2>()
                && let Some((len, tail)) = tail.split_first_chunk::<4>()
            {
                rest = tail;
                let i = u16::from_le_bytes(*id) as usize;
                let Some(m) = Message::take(&mut rest, u32::from_le_bytes(*len) as usize) else {
                    break;
                };
                slices.insert(i, m);
            }
            result.insert(v, slices);
        }
        result
    }

    pub async fn open<C: FnMut(Request) -> Coin>(
        &mut self,
        chain: &mut Chain<C>,
        dealers: &[Accepted],
        seed: Hash,
    ) -> Result<Vec<super::Output>, Error> {
        let a = Assignment::new(self.p, dealers.len(), seed);
        let mut shares = BTreeMap::new();
        let mut bodies = vec![];
        let mut local = vec![];
        for v in self.board.here() {
            let (s, mut t, blind) = a.local(dealers.iter().map(|d| &d.inbox[&v]));
            shares.insert(v, s);
            local.push((v, t.clone()));
            if self.faults.contains(&Fault::CommittedWrong(v)) {
                let last = t.len() - 1;
                t[last] = t[last] + F(1);
            }
            bodies.push((v, opening(&t, blind)));
        }
        let digests = bodies.iter().map(|(v, b)| (*v, digest(b).to_vec()));
        let commits = self.board.posts(Kind::Commit, digests.collect()).await;
        for (v, body) in &mut bodies {
            if self.faults.contains(&Fault::Wrong(*v)) {
                body[32 + EXT_BYTES] ^= 1;
            }
        }
        let coin = chain.draw(
            Stage::CommittedT,
            commits
                .iter()
                .filter(|(v, msg)| self.board.readable(Kind::Commit, **v, PUBLIC, msg))
                .map(|(v, _)| self.board.record(Kind::Commit, *v)),
        )?;
        let r = K::sample_shake(b"bitslot/project", &[&coin], self.p.keys * 768);
        let total = self.projections(dealers, &a, &r).await?;
        let striped = crate::stripes::use_stripes(self.p);
        // By sender and receiver; an opening for all has one receiver.
        let mut posts: BTreeMap<usize, BTreeMap<usize, Message>> = if striped {
            let split = |(v, body): &(usize, Vec<u8>)| {
                let slices = crate::stripes::split(self.p, body);
                (*v, slices.into_iter().map(|s| s.1).collect())
            };
            let slices = bodies.iter().map(split).collect();
            let dealt = self.board.deal(Kind::Slice, slices).await;
            dealt.into_iter().map(|(v, d)| (v, d.packets)).collect()
        } else {
            let opened = self.board.posts(Kind::Open, bodies).await;
            let one = |(v, m)| (v, BTreeMap::from([(PUBLIC, m)]));
            opened.into_iter().map(one).collect()
        };
        for (v, msgs) in &mut posts {
            if self.faults.contains(&Fault::Forged(*v))
                && let Some(mut first) = msgs.first_entry()
            {
                first.get_mut().body[0] ^= 1;
            }
        }
        let mut blamed = vec![];
        let mut audit = crate::stripes::Audit::default();
        let fast = if striped {
            self.striped(chain, &posts, &local, &mut audit).await?
        } else {
            None
        };
        let t = if let Some(t) = fast {
            t
        } else {
            if striped {
                // Everybody shows what it sent.
                posts = self.relay(posts).await;
            }
            let mut valid = vec![];
            for (&v, post) in &posts {
                let Some(commit) = commits.get(&v) else {
                    continue;
                };
                match judge(
                    self.board,
                    v,
                    commit,
                    &post.values().collect::<Vec<_>>(),
                    &r,
                    at(&total, F(v as u16 + 1)),
                ) {
                    Verdict::Ignore => (),
                    Verdict::Blame => blamed.push(v),
                    Verdict::Valid(t) => valid.push((v, t)),
                }
            }
            let t = reconstruct(self.p.k(), &valid)?;
            if striped {
                blamed.extend(audit.blame(self.p, self.board, &t, &valid));
                blamed.sort_unstable();
                blamed.dedup();
            }
            t
        };
        let rejected: Vec<_> = (0..self.p.n)
            .filter(|v| !dealers.iter().any(|d| d.id == *v))
            .collect();
        let bytes = super::Bytes {
            posted: self.board.public,
            private: self.board.private[self.board.here().start],
        };
        Ok(a.rho
            .iter()
            .enumerate()
            .map(|(i, rho)| {
                let mut ek = [0; 1184];
                ring::encode(&t[i * 768..][..768], &mut ek[..1152]);
                ek[1152..].copy_from_slice(rho);
                super::Output {
                    ek,
                    n: self.p.n,
                    shares: shares
                        .iter()
                        .map(|(v, s)| (*v, s[i * 768..][..768].to_vec()))
                        .collect(),
                    rejected: rejected.clone(),
                    blamed: blamed.clone(),
                    bytes,
                }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bitslot_judgment() {
        let mut board = crate::setup(16);
        let net = board.net();
        let r = vec![K::ONE; 768];
        for v in 0..16 {
            let good = opening(&[F(0); 768], K::ZERO);
            let mut changed = good.clone();
            changed[0] ^= 1;
            let mut wrong = good.clone();
            wrong[32 + EXT_BYTES] = 1;
            let mut bad_blind = good.clone();
            bad_blind[32..34].fill(255);
            let mut bad_t = good.clone();
            bad_t[32 + EXT_BYTES..34 + EXT_BYTES].fill(255);
            let mut long = good.clone();
            long.push(0);
            let bodies = [good.clone(), changed, wrong, bad_blind, bad_t, long, vec![]];
            let digests = bodies
                .iter()
                .enumerate()
                .map(|(i, b)| (v, digest(if i == 1 { &good } else { b }).to_vec()))
                .collect();
            let commits = block(&net, board.notices(Kind::Commit, digests));
            let bodies = bodies.into_iter().map(|b| (v, b)).collect();
            let posts = block(&net, board.notices(Kind::Open, bodies));
            let decide = |c: &Message, b: &Message| judge(&board, v, c, &[b], &r, K::ZERO);
            let commit = &commits[0].1;
            let post = &posts[0].1;
            assert_eq!(decide(commit, post), Verdict::Valid(vec![F(0); 768]));
            let mut forged = commit.clone();
            forged.body[0] ^= 1;
            assert_eq!(decide(&forged, post), Verdict::Ignore);
            let mut forged = post.clone();
            forged.body[0] ^= 1;
            assert_eq!(decide(commit, &forged), Verdict::Ignore);
            for i in 1..7 {
                assert_eq!(decide(&commits[i].1, &posts[i].1), Verdict::Blame);
            }
        }
    }
}

#[test]
fn bitslot_forged_message_blames_nobody() {
    let mut board = crate::setup(16);
    let net = board.net();
    let body = opening(&[F(0); 768], K::ZERO);
    let c = block(&net, board.post(Kind::Commit, 0, digest(&body).to_vec()));
    // In one round 0 opens, and 3 sends an opening of its own making. Each
    // is under its own sender's statement.
    let mut posts = block(&net, board.posts(Kind::Open, vec![(0, body), (3, vec![1])]));
    let (fake, real) = (posts.remove(&3).unwrap(), posts.remove(&0).unwrap());
    assert!(board.readable(Kind::Open, 3, PUBLIC, &fake));
    assert!(!board.readable(Kind::Open, 0, PUBLIC, &fake));
    assert_eq!(
        judge(&board, 0, &c, &[&fake], &[K::ONE; 768], K::ZERO),
        Verdict::Ignore
    );
    assert!(matches!(
        judge(&board, 0, &c, &[&real], &[K::ONE; 768], K::ZERO),
        Verdict::Valid(_)
    ));
}
