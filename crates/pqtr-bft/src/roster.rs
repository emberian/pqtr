//! Voting powers, rosters and the thresholds a relying party can ask for.
use pqtr_core::{Hash, keccak, sig::VerifyKey};
use std::collections::HashSet;
use std::sync::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterError {
    Empty,
    ZeroPower,
    /// The powers do not add up in 64 bits, or there are too many seats.
    TooLarge,
    /// Not total >= 3 * faults + 1.
    Faults,
}

/// Voting power per seat, and the most power that may be faulty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Powers {
    power: Vec<u64>,
    total: u64,
    faults: u64,
}

impl Powers {
    /// `faults` defaults to the largest F with 3F < total.
    pub fn new(power: Vec<u64>, faults: Option<u64>) -> Result<Self, RosterError> {
        if power.is_empty() {
            return Err(RosterError::Empty);
        }
        if power.contains(&0) {
            return Err(RosterError::ZeroPower);
        }
        let total = power
            .iter()
            .try_fold(0u64, |a, b| a.checked_add(*b))
            .filter(|_| power.len() < u32::MAX as usize)
            .ok_or(RosterError::TooLarge)?;
        let most = (total - 1) / 3;
        let faults = faults.unwrap_or(most);
        if faults > most {
            return Err(RosterError::Faults);
        }
        Ok(Self {
            power,
            total,
            faults,
        })
    }

    pub fn equal(n: usize) -> Result<Self, RosterError> {
        Self::new(vec![1; n], None)
    }

    pub fn n(&self) -> usize {
        self.power.len()
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn faults(&self) -> u64 {
        self.faults
    }

    /// The paper's 2f + 1: total - F. Two quorums share more than F for
    /// every total above 3F, and at the largest F it is "more than 2/3".
    pub fn quorum(&self) -> u64 {
        self.total - self.faults
    }

    pub fn of(&self, seat: u32) -> u64 {
        self.power.get(seat as usize).copied().unwrap_or(0)
    }

    /// The power of distinct seats.
    pub fn sum(&self, seats: impl IntoIterator<Item = u32>) -> u64 {
        seats.into_iter().map(|s| self.of(s)).sum()
    }

    /// proposer(h, round): every seat in turn, whatever its power.
    pub fn proposer(&self, height: u64, round: u32) -> u32 {
        let n = self.n() as u64;
        ((height % n + u64::from(round) % n) % n) as u32
    }
}

pub struct Roster {
    keys: Vec<VerifyKey>,
    powers: Powers,
    digest: Hash,
    /// Signatures already found good, for [Roster::remembering].
    good: Option<Mutex<HashSet<Hash>>>,
}

impl Roster {
    pub fn new(members: Vec<(VerifyKey, u64)>, faults: Option<u64>) -> Result<Self, RosterError> {
        let (keys, power): (Vec<_>, Vec<_>) = members.into_iter().unzip();
        let powers = Powers::new(power, faults)?;
        let mut enc = powers.faults.to_le_bytes().to_vec();
        for (k, p) in keys.iter().zip(&powers.power) {
            enc.extend(p.to_le_bytes());
            enc.extend(k.bytes());
        }
        Ok(Self {
            digest: keccak(&[b"pqtr/bft/v1/roster", &enc]),
            keys,
            powers,
            good: None,
        })
    }

    /// Check each signature once however many nodes share this roster: for
    /// simulations, where every node verifies every vote. The set grows
    /// without bound.
    pub fn remembering(mut self) -> Self {
        self.good = Some(Mutex::default());
        self
    }

    /// Is this the seat's signature?
    pub fn check(&self, seat: u32, ctx: &[u8], digest: &Hash, sig: &[u8]) -> bool {
        let Some(key) = self.keys.get(seat as usize) else {
            return false;
        };
        let Some(good) = &self.good else {
            return key.verify(ctx, digest, sig);
        };
        let len = (ctx.len() as u64).to_le_bytes();
        let mark = keccak(&[&seat.to_le_bytes(), &len, ctx, digest, sig]);
        if good.lock().is_ok_and(|g| g.contains(&mark)) {
            return true;
        }
        let ok = key.verify(ctx, digest, sig);
        if ok && let Ok(mut g) = good.lock() {
            g.insert(mark);
        }
        ok
    }

    pub fn powers(&self) -> &Powers {
        &self.powers
    }

    pub fn keys(&self) -> &[VerifyKey] {
        &self.keys
    }

    pub fn key(&self, seat: u32) -> Option<&VerifyKey> {
        self.keys.get(seat as usize)
    }

    /// Commits to the keys, the powers and F, so to the size and quorum.
    pub fn digest(&self) -> Hash {
        self.digest
    }

    pub fn seat_of(&self, key: &VerifyKey) -> Option<u32> {
        let bytes = key.bytes();
        let at = self.keys.iter().position(|k| k.bytes() == bytes)?;
        Some(at as u32)
    }
}

/// What a relying party asks of a certificate: a rule and not a number,
/// because rosters change size. The result is never below the quorum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Threshold {
    Quorum,
    /// The quorum and this much more, up to everybody.
    Plus(u64),
    /// The larger of the quorum and more than two thirds.
    TwoThirds,
    All,
}

impl Threshold {
    pub fn of(self, p: &Powers) -> u64 {
        let q = p.quorum();
        match self {
            Self::Quorum => q,
            Self::Plus(k) => q.saturating_add(k).min(p.total),
            Self::TwoThirds => q.max(p.total - (p.total - 1) / 3),
            Self::All => p.total,
        }
    }
}
