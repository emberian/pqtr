//! The internal sharing and policy functions, callable from the pqtr-conformance tests.
//! Every function here calls the function the envelope itself calls; nothing is reimplemented.
use crate::policy::{self, Formula};
use crate::{Error, sharing};

pub type Word = sharing::Word;
pub const MAX_X: usize = sharing::MAX_X;

pub fn mul(a: u16, b: u16) -> u16 {
    pqtr_arith::gf16::mul(a, b)
}
pub fn inverse(a: u16) -> u16 {
    pqtr_arith::gf16::inv(a)
}
pub fn split(key: &Word, coeffs: &[Word], n: usize) -> Result<Vec<Word>, Error> {
    sharing::split(key, coeffs, n).map(|s| s.to_vec())
}
pub fn evaluate(key: &Word, coeffs: &[Word], x: u16) -> Word {
    let mut out = [0; 32];
    sharing::evaluate(key, coeffs, x, &mut out);
    out
}
pub fn reconstruct(points: &[(u16, Word)], t: usize) -> Result<Word, Error> {
    sharing::reconstruct(points, t).map(|k| *k)
}

pub struct Compiled(policy::Compiled);
pub struct Plan(policy::Plan);

impl Compiled {
    pub fn new(formula: &Formula, sizes: &[usize]) -> Result<Self, Error> {
        policy::Compiled::new(formula, sizes).map(Self)
    }
    /// (roster, position) of every leaf, in wire order.
    pub fn leaves(&self) -> &[(usize, usize)] {
        &self.0.leaves
    }
    /// The threshold of every gate, in the order `distribute` asks for coefficients.
    pub fn gate_thresholds(&self) -> Vec<usize> {
        self.0.gates.iter().map(|g| g.k).collect()
    }
    pub fn encoding(&self) -> &[u8] {
        &self.0.encoding
    }
    pub fn distribute(
        &self,
        key: &Word,
        coeffs: &mut dyn FnMut(usize, usize) -> Vec<Word>,
    ) -> Result<Vec<Word>, Error> {
        self.0
            .distribute(key, &mut |g, m| zeroize::Zeroizing::new(coeffs(g, m)))
            .map(|s| s.to_vec())
    }
    pub fn plan(&self, have: &[bool]) -> Option<Plan> {
        self.0.plan(have).map(Plan)
    }
    pub fn reconstruct(&self, plan: &Plan, shares: &[Option<Word>]) -> Result<Word, Error> {
        self.0.reconstruct(&plan.0, shares).map(|k| *k)
    }
}

impl Plan {
    /// The leaves the plan reads.
    pub fn leaves(&self) -> &[usize] {
        &self.0.leaves
    }
}

// The master tree and the ticket space.
use crate::master::{self, Master};
use crate::tag::Tag;

/// Bytes of a tree position; a position is its first bits, the rest zero.
pub const WIDE: usize = master::WIDE;
/// Depth of a tag's node.
pub const TAG_BITS: usize = master::BITS;

pub fn tag_position(tag: Tag) -> [u8; WIDE] {
    master::wide(tag)
}
pub fn ticket_position(tag: Tag, depth: u8, index: u32) -> [u8; WIDE] {
    crate::tickets::position(tag, depth, index)
}
pub fn ggm_child(value: &[u8; 32], bit: u8) -> [u8; 32] {
    *master::child(value, bit)
}
pub fn puncture_prefix(m: &mut Master, path: &[u8; WIDE], bits: usize) {
    m.puncture_prefix(path, bits)
}
pub fn master_node(m: &Master, path: &[u8; WIDE], bits: usize) -> Result<[u8; 32], Error> {
    m.node(path, bits).map(|v| *v)
}
