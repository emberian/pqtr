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

impl Round<'_> {
    pub fn striped<C: FnMut(Request) -> Coin>(
        &mut self,
        chain: &mut Chain<C>,
        posts: &[Vec<Message>],
        local: &[Vec<F>],
    ) -> Result<Option<Vec<F>>, Error> {
        let p = self.p;
        let mut candidate = vec![];
        for i in 0..p.n {
            let points: Option<Vec<_>> = posts
                .iter()
                .enumerate()
                .map(|(v, msgs)| Some((v, slice(p, self.board, v, i, &msgs[i])?)))
                .collect();
            let Some(points) = points else {
                return Ok(None);
            };
            let Ok(mut stripe) = reconstruct(p.k(), &points) else {
                return Ok(None);
            };
            if self.faults.contains(&Fault::BadClaim(i)) {
                stripe[0] = stripe[0] + F(1);
            }
            let claim = self
                .board
                .post(Kind::Claim, i, &self.keys[i], fields(&stripe));
            if !ring::decode_canonical(&claim.body, &mut stripe) {
                return Ok(None);
            }
            candidate.extend(stripe);
        }
        let seed = chain.draw(
            Stage::Claims,
            (0..p.n).map(|i| self.board.record(Kind::Claim, i)),
        )?;
        let weights = K::sample_shake(b"bitslot/confirm", &[&seed], candidate.len());
        let mut values = vec![];
        for (v, t) in local.iter().enumerate() {
            let mut y = dot_base_ext(t, &weights);
            if self.faults.contains(&Fault::BadConfirm(v)) {
                y = y + K::ONE;
            }
            let msg = self
                .board
                .post(Kind::Confirm, v, &self.keys[v], encode(&[y]));
            let Some(y) = decode(&msg.body, 1) else {
                return Ok(None);
            };
            values.push(y[0]);
        }
        Ok(confirms(p, &values, dot_base_ext(&candidate, &weights)).then_some(candidate))
    }
}
