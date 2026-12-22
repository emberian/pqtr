//! Following an instance from outside: from an anchor along the hand-offs,
//! under one threshold rule.
use crate::msg::{Certificate, Receipt};
use crate::roster::{Roster, Threshold};
use pqtr_core::Hash;
use std::sync::Arc;

/// An epoch as a follower knows it.
#[derive(Clone)]
pub struct Entry {
    pub epoch: u64,
    pub roster: Arc<Roster>,
    /// Digest and length of the chain when the epoch began.
    pub closing: Hash,
    pub start: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FollowError {
    /// Not a certificate of the entry's epoch, roster and closing digest at
    /// the rule's threshold.
    Certificate,
    /// Not a hand-off in the last block of the certified chain, or not to
    /// this roster.
    Handoff,
    /// The statement is not where the receipt says.
    Opening,
    /// Made in an epoch before the anchor's, or in none the follower knows.
    Epoch,
}

pub struct Follower {
    instance: Hash,
    rule: Threshold,
    entries: Vec<Entry>,
}

impl Follower {
    pub fn new(instance: Hash, rule: Threshold, anchor: Entry) -> Self {
        Self {
            instance,
            rule,
            entries: vec![anchor],
        }
    }

    pub fn newest(&self) -> &Entry {
        &self.entries[self.entries.len() - 1]
    }

    fn counts(&self, c: &Certificate, e: &Entry) -> bool {
        c.instance == self.instance
            && c.epoch == e.epoch
            && c.closing == e.closing
            && c.height > e.start
            && c.verify(&e.roster, self.rule.of(e.roster.powers()))
    }

    /// Record the successor of the newest entry. The first one stays.
    pub fn advance(&mut self, r: &Receipt, roster: Arc<Roster>) -> Result<(), FollowError> {
        let handoff = r.closes().ok_or(FollowError::Handoff)?;
        if handoff.roster != roster.digest() {
            return Err(FollowError::Handoff);
        }
        if !self.counts(&r.cert, self.newest()) {
            return Err(FollowError::Certificate);
        }
        self.entries.push(Entry {
            epoch: handoff.epoch,
            roster,
            closing: r.cert.digest,
            start: r.cert.height,
        });
        Ok(())
    }

    /// Accept a statement: of the newest epoch on a certificate of that
    /// epoch, of an earlier one on its place in the chain that epoch closed
    /// with. A retired roster's signatures count for nothing.
    pub fn accept(&self, r: &Receipt) -> Result<(), FollowError> {
        let made = r.height();
        let newest = self.newest();
        if made > newest.start {
            if !r.opens() {
                return Err(FollowError::Opening);
            }
            return if self.counts(&r.cert, newest) {
                Ok(())
            } else {
                Err(FollowError::Certificate)
            };
        }
        let after = self
            .entries
            .windows(2)
            .find(|w| made > w[0].start && made <= w[1].start);
        let next = &after.ok_or(FollowError::Epoch)?[1];
        if r.cert.instance == self.instance && r.opens_under(&next.closing, next.start) {
            Ok(())
        } else {
            Err(FollowError::Opening)
        }
    }
}
