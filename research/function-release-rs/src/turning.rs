//! Where a non-increasing sequence of shared values stops being positive,
//! found with no opening that is not masked.
//!
//! The signs [x_o > 0] of a sequence that only falls are ones and then zeros.
//! Cut the places into blocks of `size` (the last possibly short); compare
//! the first entry of every block (u_j); u_j − u_{j+1} marks the one block in
//! which the signs turn, or no block if x_0 ≤ 0 (e_j); select that block's
//! entries under shares (P_o = e_j·x_o, summed by place in the block) and
//! compare those (v_q). From these, with no further comparison:
//! - the number of positive entries is size·Σ_j u_{j+1} + Σ_j e_j + Σ_q v_q,
//!   linear in what is held (`positives`);
//! - max(x_o, 0) = u_{j+1}·x_o + v_q·P_o, two products (`clip` in `clear.rs`),
//!   where for the first place of a block v_0·P_o is P_o itself, because the
//!   marked block's first entry is positive.
//!
//! About 2√m comparisons and m products for a sequence of m, in four rounds;
//! many sequences share the rounds. The clamp of the fills and the hidden
//! counts of the multi-good search both use it.
use super::*;

/// One sequence's search, held as sharings.
pub(crate) struct Turning {
    pub shape: Clamp,
    /// [x at the head of block j > 0].
    pub u: Vec<Row>,
    /// u_j − u_{j+1}: the block where the signs turn.
    pub e: Vec<Row>,
    /// e_{block(o)}·x_o for every place o.
    pub picked: Vec<Row>,
    /// [Σ_{o at place q} picked_o > 0] for q = 1..size, at index q − 1.
    pub v: Vec<Row>,
}

impl Engine {
    /// The searches of several sequences in the same four rounds. Every entry
    /// must lie within ±bound, and each sequence must not increase.
    pub(crate) fn turnings(&mut self, seqs: &[Vec<Row>], bound: u32) -> Result<Vec<Turning>> {
        let k = self.k;
        let shapes: Vec<Clamp> = seqs.iter().map(|s| Clamp::of(s.len())).collect();
        let mut heads = vec![];
        for (s, c) in seqs.iter().zip(&shapes) {
            for j in 0..c.count {
                heads.push((heads.len(), s[j * c.size].clone()))
            }
        }
        let mut u = if heads.is_empty() {
            vec![]
        } else {
            self.gts_as(BLOCK, heads, bound)?
        }
        .into_iter();
        let mut out = vec![];
        let mut reqs = vec![];
        for (s, c) in seqs.iter().zip(&shapes) {
            let us: Vec<Row> = u.by_ref().take(c.count).collect();
            let e: Vec<Row> = (0..c.count)
                .map(|j| match us.get(j + 1) {
                    Some(next) => self.sub(&us[j], next),
                    None => us[j].clone(),
                })
                .collect();
            for (o, x) in s.iter().enumerate() {
                reqs.push(("select", reqs.len(), e[o / c.size].clone(), x.clone()))
            }
            out.push(Turning {
                shape: *c,
                u: us,
                e,
                picked: vec![],
                v: vec![],
            })
        }
        let mut picked = self.products(reqs)?.into_iter();
        let mut tests = vec![];
        for (t, s) in out.iter_mut().zip(seqs) {
            t.picked = picked.by_ref().take(s.len()).collect();
            let mut chosen = vec![self.constant(0); t.shape.size];
            for (o, p) in t.picked.iter().enumerate() {
                k.axpy(&mut chosen[o % t.shape.size], 1, p)
            }
            for x in chosen
                .into_iter()
                .skip(1)
                .take(t.shape.slots.saturating_sub(1))
            {
                tests.push((tests.len(), x))
            }
        }
        let mut v = if tests.is_empty() {
            vec![]
        } else {
            self.gts_as(SLOT, tests, bound)?
        }
        .into_iter();
        for t in &mut out {
            let places = t.shape.size.min(t.shape.slots).saturating_sub(1);
            t.v = v.by_ref().take(places).collect();
        }
        Ok(out)
    }
}

impl Turning {
    /// The number of positive entries, as a sharing.
    pub fn positives(&self, e: &Engine) -> Row {
        let k = e.k;
        let mut n = e.constant(0);
        // Σ_j u_{j+1}: the blocks wholly positive.
        for u in self.u.iter().skip(1) {
            k.axpy(&mut n, self.shape.size as u32, u)
        }
        for x in self.e.iter().chain(&self.v) {
            k.axpy(&mut n, 1, x)
        }
        n
    }
}
