//! Proof that a validator broke a rule that no honest validator breaks.
//!
//! The rules: one vote per kind and round; one RATIFY per height; one
//! closing digest per epoch; a RATIFY only for a digest that extends the
//! last one; nothing after a hand-off in its epoch. An honest validator
//! keeps them if it never loses its durable record (`node::Durable`).
//!
//! Precommits of one validator for two blocks in two rounds are not here:
//! Algorithm 1 allows them.
use crate::msg::{Certificate, InChain, Ratify, Receipt, Vote};
use crate::roster::Roster;
use pqtr_core::Hash;

/// Two certificates of one epoch on chains of which neither extends the
/// other.
#[derive(Clone, Debug)]
pub struct Fork {
    pub a: Certificate,
    pub b: Certificate,
    /// For different heights: the last block of the shorter chain, and the
    /// block of the longer chain at that height.
    pub at: Option<Split>,
}

#[derive(Clone, Debug)]
pub struct Split {
    pub short: (Hash, InChain),
    pub long: (Hash, InChain),
}

#[derive(Clone, Debug)]
pub enum Evidence {
    /// Two votes of one kind and round.
    DoubleVote(Box<(Vote, Vote)>),
    /// Two RATIFYs of one height, or of one epoch with two closing digests.
    DoubleRatify(Box<(Ratify, Ratify)>),
    Fork(Box<Fork>),
    /// Two hand-offs of one epoch, each in the last block of its digest.
    Handoffs(Box<(Receipt, Receipt)>),
}

fn both(a: &Certificate, b: &Certificate, roster: &Roster) -> Vec<u32> {
    let (a, b) = (a.signed_by(roster), b.signed_by(roster));
    a.intersection(&b).copied().collect()
}

fn one_epoch(a: &Certificate, b: &Certificate) -> bool {
    a.instance == b.instance && a.epoch == b.epoch
}

impl Fork {
    fn conflicting(&self) -> bool {
        let (a, b) = (&self.a, &self.b);
        if !one_epoch(a, b) {
            return false;
        }
        if a.closing != b.closing {
            return true;
        }
        if a.height == b.height {
            return a.digest != b.digest;
        }
        let (short, long) = if a.height < b.height { (a, b) } else { (b, a) };
        let Some(at) = &self.at else {
            return false;
        };
        at.short.1.height() == short.height
            && at.long.1.height() == short.height
            && at.short.0 != at.long.0
            && at
                .short
                .1
                .holds(&short.instance, &short.digest, short.height, at.short.0)
            && at
                .long
                .1
                .holds(&long.instance, &long.digest, long.height, at.long.0)
    }
}

impl Evidence {
    /// The epoch whose roster judges.
    pub fn epoch(&self) -> u64 {
        match self {
            Self::DoubleVote(p) => p.0.epoch,
            Self::DoubleRatify(p) => p.0.epoch,
            Self::Fork(f) => f.a.epoch,
            Self::Handoffs(p) => p.0.cert.epoch,
        }
    }

    /// The seats this convicts, ascending; empty if it proves nothing. Two
    /// certificates of powers k and k' convict at least k + k' - total.
    pub fn convicts(&self, instance: &Hash, roster: &Roster) -> Vec<u32> {
        match self {
            Self::DoubleVote(p) => {
                let (a, b) = &**p;
                let fits = a.instance == *instance
                    && b.instance == *instance
                    && (a.kind, a.epoch, a.height, a.round, a.seat)
                        == (b.kind, b.epoch, b.height, b.round, b.seat)
                    && a.statement() != b.statement()
                    && a.verify(roster)
                    && b.verify(roster);
                fits.then_some(a.seat).into_iter().collect()
            }
            Self::DoubleRatify(p) => {
                let (a, b) = &**p;
                let fits = a.instance == *instance
                    && b.instance == *instance
                    && (a.epoch, a.seat) == (b.epoch, b.seat)
                    && (a.closing != b.closing
                        || (a.height == b.height && a.statement() != b.statement()))
                    && a.verify(roster)
                    && b.verify(roster);
                fits.then_some(a.seat).into_iter().collect()
            }
            Self::Fork(f) => {
                if f.a.instance != *instance || !f.conflicting() {
                    return vec![];
                }
                both(&f.a, &f.b, roster)
            }
            Self::Handoffs(p) => {
                let (a, b) = &**p;
                let fits = a.cert.instance == *instance
                    && one_epoch(&a.cert, &b.cert)
                    && a.cert.digest != b.cert.digest
                    && a.closes().is_some()
                    && b.closes().is_some();
                if !fits {
                    return vec![];
                }
                both(&a.cert, &b.cert, roster)
            }
        }
    }
}
