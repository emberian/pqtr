//! Amortize the opening without a privileged collector. Each receiver
//! interpolates one disjoint stripe, then signs its candidate. A fresh coin
//! AFTER those claims checks the entire reconstructed vector. Any failure
//! goes back to the original signed openings, never to a second key.
use crate::{Error, Fault, coin::*, dealing::Round, key::reconstruct, proof::Params, wire::*};
use pqtr_mpc::{
    ext::{EXT_BYTES, Ext as K},
    field::F,
    ring,
    sharing::{dot_base_ext, interpolate, parties},
};
use std::collections::BTreeMap;

const HEADER: usize = 32 + EXT_BYTES;

// Never split a packed pair of field elements.
fn start(p: Params, i: usize) -> usize {
    3 * (384 * p.keys * i / p.n)
}

pub fn extra(p: Params) -> (usize, usize) {
    let path = 32 * p.n.next_power_of_two().ilog2() as usize;
    let private = p.n * (path + HEADER + start(p, 1));
    let posted = p.n * (32 + 2 * pqtr_core::sig::SIG_LEN + EXT_BYTES) + 1152 * p.keys;
    (private, posted)
}

pub fn use_stripes(p: Params) -> bool {
    let (private, posted) = extra(p);
    private + posted < p.n * (1152 * p.keys + HEADER)
}

pub fn split(p: Params, body: &[u8]) -> Vec<(usize, Vec<u8>)> {
    (0..p.n)
        .map(|i| {
            let lo = if i == 0 { 0 } else { HEADER + start(p, i) };
            (i, body[lo..HEADER + start(p, i + 1)].to_vec())
        })
        .collect()
}

fn slice(p: Params, board: &Board, v: usize, i: usize, msg: &Message) -> Option<Vec<F>> {
    if !board.readable(Kind::Slice, v, i, msg) {
        return None;
    }
    let data = msg.body.get(if i == 0 { HEADER.. } else { 0.. })?;
    let mut out = vec![F(0); (start(p, i + 1) - start(p, i)) * 2 / 3];
    ring::decode_canonical(data, &mut out).then_some(out)
}

// A degree test on ALL confirmations matters. Only checking the first
// k at zero would let a single faulty responder change the result.
fn confirms(p: Params, values: &[K], target: K) -> bool {
    let xs = parties(p.n);
    let k = p.k();
    let mut ys = vec![F(0)];
    ys.extend_from_slice(&xs[k..]);
    interpolate(&xs[..k], &ys)
        .chunks_exact(k)
        .zip(std::iter::once(&target).chain(&values[k..]))
        .all(|(w, &y)| dot_base_ext(w, &values[..k]) == y)
}

/// Public evidence retained for a failed confirmation. Compare claims
/// with the reconstructed constant, and confirmations only with the
/// sender's own valid opening. Never attribute a failed aggregate check.
#[derive(Default)]
pub struct Audit {
    claims: BTreeMap<usize, Message>,
    confirmations: BTreeMap<usize, Message>,
    weights: Vec<K>,
}
impl Audit {
    pub fn blame(
        &self,
        p: Params,
        board: &Board,
        t: &[F],
        valid: &[(usize, Vec<F>)],
    ) -> Vec<usize> {
        let mut blamed = vec![];
        let expected = fields(t);
        for (i, msg) in &self.claims {
            if board.readable(Kind::Claim, *i, PUBLIC, msg)
                && msg.body != expected[start(p, *i)..start(p, *i + 1)]
            {
                blamed.push(*i);
            }
        }
        for (v, row) in valid {
            if let Some(msg) = self.confirmations.get(v)
                && board.readable(Kind::Confirm, *v, PUBLIC, msg)
                && msg.body != encode(&[dot_base_ext(row, &self.weights)])
            {
                blamed.push(*v);
            }
        }
        blamed
    }
}

impl Round<'_> {
    pub async fn striped<C: FnMut(Request) -> Coin>(
        &mut self,
        chain: &mut Chain<C>,
        posts: &BTreeMap<usize, BTreeMap<usize, Message>>,
        local: &[(usize, Vec<F>)],
        audit: &mut Audit,
    ) -> Result<Option<Vec<F>>, Error> {
        let p = self.p;
        // Every receiver that can rebuild its stripe claims it.
        let mut claims = vec![];
        for i in self.board.here() {
            let points: Option<Vec<_>> = (0..p.n)
                .map(|v| {
                    let msg = posts.get(&v)?.get(&i)?;
                    Some((v, slice(p, self.board, v, i, msg)?))
                })
                .collect();
            let Some(Ok(mut stripe)) = points.map(|points| reconstruct(p.k(), &points)) else {
                continue;
            };
            if self.faults.contains(&Fault::BadClaim(i)) {
                stripe[0] = stripe[0] + F(1);
            }
            claims.push((i, fields(&stripe)));
        }
        audit.claims = self.board.posts(Kind::Claim, claims).await;
        if audit.claims.len() != p.n {
            return Ok(None);
        }
        let mut candidate = vec![];
        for (i, msg) in &audit.claims {
            let mut stripe = vec![F(0); (start(p, *i + 1) - start(p, *i)) * 2 / 3];
            if !self.board.readable(Kind::Claim, *i, PUBLIC, msg)
                || !ring::decode_canonical(&msg.body, &mut stripe)
            {
                return Ok(None);
            }
            candidate.extend(stripe);
        }
        let seed = chain.draw(
            Stage::Claims,
            (0..p.n).map(|i| self.board.record(Kind::Claim, i)),
        )?;
        audit.weights = K::sample_shake(b"bitslot/confirm", &[&seed], candidate.len());
        let weights = &audit.weights;
        let mut bodies = vec![];
        for (v, t) in local {
            let mut y = dot_base_ext(t, weights);
            if self.faults.contains(&Fault::BadConfirm(*v)) {
                y = y + K::ONE;
            }
            bodies.push((*v, encode(&[y])));
        }
        audit.confirmations = self.board.posts(Kind::Confirm, bodies).await;
        let mut values = vec![];
        for v in 0..p.n {
            let Some(msg) = audit.confirmations.get(&v) else {
                return Ok(None);
            };
            if !self.board.readable(Kind::Confirm, v, PUBLIC, msg) {
                return Ok(None);
            }
            let Some(y) = decode(&msg.body, 1) else {
                return Ok(None);
            };
            values.push(y[0]);
        }
        Ok(confirms(p, &values, dot_base_ext(&candidate, weights)).then_some(candidate))
    }
}
