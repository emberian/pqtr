//! The chain and the validators' keys around one batch, from pqtr-sched:
//! a ticketed lane founded with an admission rule, funded reservations
//! acknowledged by a quorum, cells admitted by the `Resolver`'s ticket book,
//! the decision listing the included tickets, and each validator's per-ticket
//! ML-KEM keys from its own `Master`.
//!
//! Function release never releases a ticket key on inclusion. A validator
//! derives its keys for the included tickets privately, decapsulates, and
//! erases the lane after the validity round. It publishes one ticket's key
//! (`TicketOpening`) only to show what it was dealt for that order.
//!
//! pqtr-sched has no kind for "ticketed, never released": tickets refuse
//! `Kind::Aggregate`, whose semantics this is. The lane here is a ticketed
//! `Clock` lane, closed at its deadline, whose release rule is replaced by
//! the above.
use crate::net::Pki;
use crate::seal::Roster;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, keccak, sha3_256};
use pqtr_sched::{
    Acknowledger, Admission, Cell, Commitment, Decision, Epoch, Error, Funding, Kind, Master,
    Member, OneTimeKey, Receipt, Reservation, Resolution, Resolver, Tag, Ticket, TicketOpening,
    TicketRelease,
};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use zeroize::Zeroizing;

pub const DEADLINE: u64 = 1 << 40;

/// The validators' committed schedules for one ticketed tag, and their
/// signing keys. Committing generates 2^bits ML-KEM keys per validator, so
/// runs of one shape share a registry. Masters are rebuilt from their
/// secrets per run, so erasure in one run does not touch another.
pub struct Registry {
    pub tag: Tag,
    pub bits: u8,
    pub epochs: Vec<Epoch>,
    secrets: Vec<[u8; 32]>,
    pub pki: Arc<Pki>,
}

impl Registry {
    pub fn get(tag: Tag, n: usize, bits: u8) -> Arc<Self> {
        static CACHE: OnceLock<Mutex<HashMap<(Vec<u8>, usize, u8), Arc<Registry>>>> =
            OnceLock::new();
        let key = (tag.encode().to_vec(), n, bits);
        let cache = CACHE.get_or_init(Mutex::default);
        if let Some(r) = cache.lock().unwrap().get(&key) {
            return r.clone();
        }
        let seed = sha3_256(&[b"pqtr/frel/v1/registry", &key.0, &(n as u64).to_le_bytes()]);
        let secrets: Vec<[u8; 32]> = (0..n)
            .map(|j| sha3_256(&[&seed, &(j as u64).to_le_bytes()]))
            .collect();
        let epochs = secrets
            .iter()
            .enumerate()
            .map(|(j, s)| {
                Master::from_secret(Zeroizing::new(*s))
                    .commit_ticketed(member(j), &[], &[(tag, bits)])
                    .expect("a ticketed tag")
            })
            .collect();
        let r = Arc::new(Self {
            tag,
            bits,
            epochs,
            secrets,
            pki: Arc::new(Pki::new(&seed, n)),
        });
        cache.lock().unwrap().insert(key, r.clone());
        r
    }
    pub fn commitment(&self, j: usize) -> Commitment {
        self.epochs[j].commitment()
    }
}

/// Validator j is member j + 1, its Shamir point.
pub fn member(j: usize) -> Member {
    j as Member + 1
}

/// The chain's ledger: payments charged once each.
#[derive(Default)]
struct Funds {
    unspent: BTreeSet<Hash>,
    minted: u64,
}

impl Funds {
    fn pay(&mut self) -> Hash {
        self.minted += 1;
        let r = keccak(&[b"pqtr/frel/v1/payment", &self.minted.to_le_bytes()]);
        self.unspent.insert(r);
        r
    }
}

impl Funding for Funds {
    fn charge(&mut self, _: &Reservation, reference: &Hash) -> Result<(), Error> {
        if self.unspent.remove(reference) {
            Ok(())
        } else {
            Err(Error::Unfunded)
        }
    }
}

/// Why a show settles against someone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Owner,
    Member,
}

pub struct World {
    pub reg: Arc<Registry>,
    masters: Vec<Master>,
    resolver: Resolver,
    admission: Admission,
    acks: Vec<Acknowledger>,
    funds: Funds,
    height: u64,
    /// Each validator's private derivation for the included tickets. Never
    /// published; dropped by `erase`.
    releases: Vec<Option<TicketRelease>>,
    /// ML-DSA acknowledgments issued, for counting.
    pub acknowledgments: usize,
}

impl World {
    pub fn new(reg: Arc<Registry>) -> Self {
        let n = reg.epochs.len();
        let t = n / 2 + 1;
        let admission = Admission::new(
            (0..n).map(|j| reg.pki.verifying_key(j)).collect(),
            t,
            DEADLINE,
        )
        .unwrap();
        let mut resolver = Resolver::new(reg.tag.slot.chain_id, reg.tag.slot.epoch);
        resolver
            .found_ticketed(
                reg.tag.lane(),
                Resolution {
                    kind: Kind::Clock,
                    outcomes: 1,
                    deadline: DEADLINE,
                    verifier: vec![],
                },
                reg.bits,
                admission.clone(),
            )
            .unwrap();
        Self {
            masters: reg
                .secrets
                .iter()
                .map(|s| Master::from_secret(Zeroizing::new(*s)))
                .collect(),
            acks: (0..n)
                .map(|j| Acknowledger::new(j as u16, reg.pki.signing_key(j)))
                .collect(),
            releases: vec![],
            reg,
            resolver,
            admission,
            funds: Funds::default(),
            height: 0,
            acknowledgments: 0,
        }
    }
    fn block(&mut self) -> u64 {
        self.height += 1;
        self.height
    }
    /// The roster an owner seals to for `ticket`: every validator's published
    /// key, checked against its record.
    pub fn roster(&self, ticket: Ticket, policy: &[u8], p: u32, len: usize) -> Roster {
        let members: Vec<_> = self
            .reg
            .epochs
            .iter()
            .map(|e| (e.commitment(), e.publish_ticket(ticket).unwrap()))
            .collect();
        Roster::new(ticket, &members, policy, p, len).expect("keys from the registry")
    }
    /// A funded request for the lowest free ticket in one block, a quorum
    /// receipt in the next.
    pub fn reserve(&mut self, holder: Hash) -> Result<Ticket, Error> {
        let ticket = self
            .resolver
            .next_free(self.reg.tag)
            .ok_or(Error::TicketTaken)?;
        let r = Reservation { ticket, holder };
        let funding = self.funds.pay();
        let h = self.block();
        self.resolver.request(h, &r, &funding, &mut self.funds)?;
        let t = self.admission.threshold();
        let acks = self.acks[..t]
            .iter_mut()
            .map(|a| a.ack(&self.admission, &r, &funding, h))
            .collect::<Result<Vec<_>, _>>()?;
        self.acknowledgments += t;
        let receipt = Receipt::new(r, funding, h, acks);
        let h = self.block();
        self.resolver.acknowledge(h, &receipt)?;
        Ok(ticket)
    }
    pub fn admit(&mut self, cell: &Cell) -> Result<u32, Error> {
        let h = self.block();
        self.resolver.admit_cell(h, cell)
    }
    /// Close the lane at its deadline and commit that block. Only then is
    /// there a decision, and only then does anything about the batch leave a
    /// validator.
    pub fn decide(&mut self) -> Result<Decision, Error> {
        self.height = self.height.max(DEADLINE);
        self.resolver.tick(self.height)?;
        self.resolver.commit(self.height)?;
        let d = self.resolver.decision(Kind::Clock, self.reg.tag.lane())?;
        self.derive(&d.included().unwrap_or(&[]).to_vec());
        Ok(d)
    }
    /// Each validator's private derivation of the included tickets' keys.
    pub fn derive(&mut self, included: &[u32]) {
        self.releases = (0..self.masters.len())
            .map(|j| {
                (!included.is_empty()).then(|| {
                    self.masters[j]
                        .ticket_release(&self.reg.epochs[j], self.reg.tag, included)
                        .unwrap()
                })
            })
            .collect();
    }
    /// Whether validator j can no longer derive any key of the lane.
    #[cfg(test)]
    pub fn punctured(&self, j: usize) -> bool {
        self.releases.is_empty()
            && self.masters[j]
                .ticket_release(&self.reg.epochs[j], self.reg.tag, &[0])
                .is_err()
    }
    /// Validator j's private key for an included ticket.
    pub fn ticket_key(&self, j: usize, ticket: u32) -> kem::MlKem768KeyPair {
        let seed = self.releases[j].as_ref().unwrap().seed(ticket).unwrap();
        kem::generate_key_pair(*seed)
    }
    /// What validator j publishes to show its dealing for one ticket.
    pub fn show(&self, j: usize, ticket: u32) -> TicketOpening {
        self.releases[j].as_ref().unwrap().opening(ticket).unwrap()
    }
    /// Every validator erases the lane: its ticket subtree and its private
    /// derivations. A later corruption opens nothing sealed to it.
    pub fn erase(&mut self) {
        for m in &mut self.masters {
            m.puncture_lane(self.reg.tag)
        }
        self.releases.clear();
    }
    /// Order i's one-time admission key and the holder it commits to. The
    /// holder is a pure function of the key (6,120 hash chain steps), so the
    /// simulation remembers it per key.
    pub fn holder(seed: &Hash, i: usize) -> (OneTimeKey, Hash) {
        static HOLDERS: OnceLock<Mutex<HashMap<Hash, Hash>>> = OnceLock::new();
        let s = sha3_256(&[b"pqtr/frel/v1/holder", seed, &(i as u64).to_le_bytes()]);
        let key = OneTimeKey::from_seed(Zeroizing::new(s));
        let cache = HOLDERS.get_or_init(Mutex::default);
        let known = cache.lock().unwrap().get(&s).copied();
        let h = known.unwrap_or_else(|| {
            let h = key.holder();
            cache.lock().unwrap().insert(s, h);
            h
        });
        (key, h)
    }
}

/// The public check of a show: the opening is j's, for this ticket, verifies
/// against j's record, and its seed generates the key the owner sealed to.
/// Any failure is j's fault. Returns the key pair to decapsulate with.
pub fn check_show(
    reg: &Registry,
    j: usize,
    ticket: Ticket,
    opening: &TicketOpening,
) -> Result<kem::MlKem768KeyPair, Fault> {
    if opening.member != member(j) || opening.ticket != ticket {
        return Err(Fault::Member);
    }
    opening
        .verify(&reg.commitment(j), ticket.tag)
        .map_err(|_| Fault::Member)?;
    let published = reg.epochs[j].publish_ticket(ticket).map_err(|_| Fault::Member)?;
    let pair = kem::generate_key_pair(opening.seed);
    if pair.pk() != &published.key {
        return Err(Fault::Member);
    }
    Ok(pair)
}
