//! The decided chain: blocks, their digest, the record of votes, epochs.
//! Everything here is a function of the decided blocks, so all validators
//! read the same.
use crate::machine::{Kind, Limits, LockRule, Timer, Value};
use crate::msg::{
    Block, Certificate, Claim, Commit, Handoff, InChain, Ratify, Receipt, Vote, chain_digest,
};
use crate::roster::Roster;
use pqtr_core::{Hash, merkle::Tree};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Time a node waits, in the driver's units: base + round * step.
#[derive(Clone, Copy, Debug)]
pub struct Waits {
    pub propose: u64,
    pub prevote: u64,
    pub precommit: u64,
    pub step: u64,
    /// How long a node that has decided waits for the RATIFYs of the height
    /// before it starts the next one, so that its block can record them. It
    /// starts at once when it holds everybody's. None never waits, which is
    /// line 54 as printed.
    pub commit: Option<u64>,
}

impl Waits {
    pub fn of(&self, timer: Timer, round: u32) -> u64 {
        let base = match timer {
            Timer::Propose => self.propose,
            Timer::Prevote => self.prevote,
            Timer::Precommit => self.precommit,
            Timer::Commit => return self.commit.unwrap_or(0),
        };
        base.saturating_add(self.step.saturating_mul(u64::from(round)))
    }
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            propose: 40,
            prevote: 20,
            precommit: 20,
            step: 20,
            commit: Some(20),
        }
    }
}

/// What every member of an instance agrees on beforehand.
#[derive(Clone)]
pub struct Config {
    pub instance: Hash,
    /// Rosters by the first height of their epoch, from height 1 on. The
    /// block before a new epoch carries the hand-off to it.
    pub epochs: BTreeMap<u64, Arc<Roster>>,
    pub rule: LockRule,
    pub limits: Limits,
    pub waits: Waits,
    /// Heights ahead of its own for which a node keeps messages.
    pub heights_ahead: u64,
    /// A vote of height h can go on record in blocks h + 1 to h + late.
    pub late: u64,
    /// Votes of this round and later ones do not go on record.
    pub record_rounds: u32,
    /// Prevotes go on record too.
    pub record_prevotes: bool,
    pub max_items: usize,
    pub max_item: usize,
    pub max_ext: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// No roster for height 1, or one for height 0.
    Epochs,
    /// `late` must be at least 1.
    Late,
}

impl Config {
    pub fn new(instance: Hash, roster: Arc<Roster>) -> Self {
        Self {
            instance,
            epochs: BTreeMap::from([(1, roster)]),
            rule: LockRule::Algorithm1,
            limits: Limits::default(),
            waits: Waits::default(),
            heights_ahead: 2,
            late: 4,
            record_rounds: 16,
            record_prevotes: true,
            max_items: 1024,
            max_item: 1 << 20,
            max_ext: 1 << 20,
        }
    }

    pub fn check(&self) -> Result<(), ConfigError> {
        if self.epochs.keys().next() != Some(&1) {
            return Err(ConfigError::Epochs);
        }
        if self.late == 0 {
            return Err(ConfigError::Late);
        }
        Ok(())
    }

    /// The epoch of a height, the last height before it, and its roster.
    pub fn epoch(&self, height: u64) -> Option<(u64, u64, &Arc<Roster>)> {
        let mut before = self.epochs.range(..=height);
        let (first, roster) = before.next_back()?;
        Some((before.count() as u64, first - 1, roster))
    }

    pub fn roster(&self, height: u64) -> Option<&Arc<Roster>> {
        Some(self.epoch(height)?.2)
    }

    /// The hand-off that the block of this height must carry.
    pub fn handoff(&self, height: u64) -> Option<Handoff> {
        let next = self.epochs.get(&height.checked_add(1)?)?;
        Some(Handoff {
            epoch: self.epoch(height)?.0 + 1,
            roster: next.digest(),
        })
    }

    pub fn recorded(&self, v: &Vote) -> bool {
        v.round < self.record_rounds && (self.record_prevotes || v.kind == Kind::Precommit)
    }
}

#[derive(Clone, Debug)]
pub struct Decided {
    pub block: Arc<Block>,
    pub commit: Commit,
}

/// Why a block does not extend a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    Header,
    Handoff,
    Size,
    /// A recorded vote is outside the window or not its signer's, or there
    /// is already one on record in its place.
    Record,
}

#[derive(Clone)]
pub struct Chain {
    cfg: Arc<Config>,
    decided: Vec<Decided>,
    leaves: Vec<Hash>,
    digests: Vec<Hash>,
    // Where on the chain: index of the block, index in its record.
    votes: BTreeMap<(u64, Kind, u32, u32), (usize, usize)>,
    ratifies: BTreeMap<(u64, u32), (usize, usize)>,
}

impl Chain {
    pub fn new(cfg: Arc<Config>) -> Self {
        Self {
            digests: vec![chain_digest(&cfg.instance, 0, &[0; 32])],
            cfg,
            decided: vec![],
            leaves: vec![],
            votes: BTreeMap::new(),
            ratifies: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &Arc<Config> {
        &self.cfg
    }

    /// Heights start at 1; 0 is the empty chain.
    pub fn height(&self) -> u64 {
        self.decided.len() as u64
    }

    pub fn at(&self, height: u64) -> Option<&Decided> {
        self.decided
            .get(usize::try_from(height.checked_sub(1)?).ok()?)
    }

    /// The digest of the chain up to a height.
    pub fn digest(&self, height: u64) -> Option<Hash> {
        self.digests.get(usize::try_from(height).ok()?).copied()
    }

    pub fn head(&self) -> Hash {
        self.decided
            .last()
            .map_or(self.digests[0], |d| d.block.id())
    }

    /// The RATIFY on record for a validator and height. First recorded
    /// stands, and all readers see the same one.
    pub fn ratify(&self, height: u64, seat: u32) -> Option<&Ratify> {
        self.recorded_ratify(self.ratifies.get(&(height, seat))?)
    }

    pub fn vote(&self, height: u64, kind: Kind, round: u32, seat: u32) -> Option<&Vote> {
        self.recorded_vote(self.votes.get(&(height, kind, round, seat))?)
    }

    /// Every recorded vote of a height, by kind, round and seat.
    pub fn votes(&self, height: u64) -> impl Iterator<Item = &Vote> {
        let all = self.votes.range((height, Kind::Prevote, 0, 0)..);
        all.take_while(move |(k, _)| k.0 == height)
            .filter_map(|(_, at)| self.recorded_vote(at))
    }

    pub fn ratifies(&self, height: u64) -> impl Iterator<Item = &Ratify> {
        let all = self.ratifies.range((height, 0)..=(height, u32::MAX));
        all.filter_map(|(_, at)| self.recorded_ratify(at))
    }

    fn recorded_vote(&self, at: &(usize, usize)) -> Option<&Vote> {
        self.decided.get(at.0)?.block.record().votes.get(at.1)
    }

    fn recorded_ratify(&self, at: &(usize, usize)) -> Option<&Ratify> {
        self.decided.get(at.0)?.block.record().ratifies.get(at.1)
    }

    /// The certificate the record holds for a height.
    pub fn certificate(&self, height: u64) -> Option<Certificate> {
        let digest = self.digest(height)?;
        Certificate::collect(self.ratifies(height).filter(|r| r.digest == digest))
    }

    /// Are the RATIFYs of `height` on record all that a reader takes as the
    /// statements of that height? Yes once every seat's are, or once a
    /// quorum's power are and the chain is two blocks past `height`, or once
    /// no later block can record one (`late`). A protocol round whose
    /// statements ride in those RATIFYs ends at the first block at which this
    /// holds: one proposer that records none of them, or some, cannot end the
    /// round, and leaving out an honest seat takes the proposers of the next
    /// two blocks and leaves out at most the seats outside a quorum.
    pub fn closed(&self, height: u64) -> bool {
        let (at, Some(roster)) = (self.height(), self.cfg.roster(height)) else {
            return false;
        };
        let p = roster.powers();
        let power = p.sum(self.ratifies(height).map(|r| r.seat));
        power == p.total()
            || (power >= p.quorum() && at >= height + 2)
            || at >= height + self.cfg.late
    }

    /// May a vote of `height` be recorded in the next block?
    pub fn in_window(&self, height: u64) -> bool {
        height >= 1 && height <= self.height() && self.height() - height < self.cfg.late
    }

    pub fn has_vote(&self, v: &Vote) -> bool {
        self.votes
            .contains_key(&(v.height, v.kind, v.round, v.seat))
    }

    /// valid(v) of the algorithm, for the next height: the same answer for
    /// every validator on this chain.
    pub fn check(&self, b: &Block) -> Result<(), BlockError> {
        let (h, height) = (b.header(), self.height() + 1);
        let (epoch, _, roster) = self.cfg.epoch(height).ok_or(BlockError::Header)?;
        if h.instance != self.cfg.instance
            || h.height != height
            || h.epoch != epoch
            || h.parent != self.head()
            || h.maker != roster.powers().proposer(height, h.round)
        {
            return Err(BlockError::Header);
        }
        if b.handoff() != self.cfg.handoff(height).as_ref() {
            return Err(BlockError::Handoff);
        }
        if b.items().len() > self.cfg.max_items
            || b.items().iter().any(|i| i.len() > self.cfg.max_item)
        {
            return Err(BlockError::Size);
        }
        // Places first: strictly ascending, free and in the window. That
        // bounds how many signatures are checked.
        let r = b.record();
        let place = |v: &Vote| (v.height, v.kind, v.round, v.seat);
        let placed = r.votes.windows(2).all(|w| place(&w[0]) < place(&w[1]))
            && r.votes
                .iter()
                .all(|v| self.in_window(v.height) && self.cfg.recorded(v) && !self.has_vote(v))
            && r.ratifies
                .windows(2)
                .all(|w| (w[0].height, w[0].seat) < (w[1].height, w[1].seat))
            && r.ratifies
                .iter()
                .all(|x| self.in_window(x.height) && self.ratify(x.height, x.seat).is_none());
        let sound = |v: &Vote| self.sound_vote(v);
        if !placed || !r.votes.iter().all(sound) || !r.ratifies.iter().all(|x| self.sound_ratify(x))
        {
            return Err(BlockError::Record);
        }
        Ok(())
    }

    /// Signed by its seat for this instance and the epoch of its height.
    pub fn sound_vote(&self, v: &Vote) -> bool {
        let Some((epoch, _, roster)) = self.cfg.epoch(v.height) else {
            return false;
        };
        v.instance == self.cfg.instance
            && v.epoch == epoch
            && v.ext.data.len() <= self.cfg.max_ext
            && v.verify(roster)
    }

    pub fn sound_ratify(&self, r: &Ratify) -> bool {
        let Some((epoch, _, roster)) = self.cfg.epoch(r.height) else {
            return false;
        };
        r.instance == self.cfg.instance
            && r.epoch == epoch
            && r.ext.data.len() <= self.cfg.max_ext
            && r.verify(roster)
    }

    /// Append a block that [Chain::check] accepts and `commit` decides.
    pub fn push(&mut self, d: Decided) {
        let block = self.decided.len();
        for (i, v) in d.block.record().votes.iter().enumerate() {
            let place = (v.height, v.kind, v.round, v.seat);
            self.votes.insert(place, (block, i));
        }
        for (i, r) in d.block.record().ratifies.iter().enumerate() {
            self.ratifies.insert((r.height, r.seat), (block, i));
        }
        self.leaves.push(d.block.leaf());
        self.decided.push(d);
        let root = Tree::new(self.leaves.clone()).map_or([0; 32], |t| t.root());
        self.digests
            .push(chain_digest(&self.cfg.instance, self.height(), &root));
    }

    /// The block at `height` in the digest of the chain up to `under`.
    pub fn in_chain(&self, height: u64, under: u64) -> Option<(Hash, InChain)> {
        let blocks = u32::try_from(under).ok()?;
        let index = u32::try_from(height.checked_sub(1)?).ok()?;
        let tree = Tree::new(self.leaves.get(..blocks as usize)?.to_vec())?;
        let path = tree.path(index)?;
        let at = InChain {
            root: tree.root(),
            blocks,
            path,
        };
        Some((self.leaves[index as usize], at))
    }

    /// A receipt for statement `index` of the block at `height`, under a
    /// certificate for this chain at `cert.height`.
    pub fn receipt(&self, height: u64, index: u32, cert: Certificate) -> Option<Receipt> {
        let block = &self.at(height)?.block;
        let claim = match block.items().get(index as usize) {
            Some(item) => Claim::Item(item.clone()),
            None => Claim::Handoff(block.handoff()?.clone()),
        };
        Some(Receipt {
            claim,
            in_block: block.opening(index)?,
            in_chain: self.in_chain(height, cert.height)?.1,
            cert,
        })
    }
}
