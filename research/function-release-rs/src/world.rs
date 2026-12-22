//! The chain and the validators' keys around one batch, from pqtr-sched:
//! a ticketed lane founded with an admission rule, funded reservations
//! acknowledged by a quorum (one signature per acknowledger for a whole
//! block of them), cells admitted by the `Resolver`'s ticket book, the
//! decision listing the included tickets, and each validator's per-ticket
//! ML-KEM keys from its own `Master`.
//!
//! Function release never releases a ticket key. The key's only use is to
//! answer the ticket's owner, before the batch is decided. At the decision
//! every validator erases the lane.
//!
//! With each request the chain records the owner's *contact*, the root of
//! its ciphertexts to the validators (`mask`). Whoever is recorded first
//! for a ticket has it; an owner checks the record before it uses the
//! ticket, so a copied request with another contact costs its maker the
//! fee and gains nothing.
//!
//! The lane is of pqtr-sched's kind for this, `Kind::Sealed`: ticketed,
//! closed by the clock, and never released. A validator takes a ticket's key
//! for its own use while the lane is open, and the crate's release rule, run
//! on the decision, publishes nothing and erases the lane.
use crate::mask::Roster;
use crate::net::Pki;
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, keccak, sha3_256};
use pqtr_sched::{
    Acknowledger, Admission, Cell, Decision, Epoch, Error, Funding, Grant, Kind, Master, Member,
    OneTimeKey, Receipt, Reservation, Resolution, Resolver, Tag, Ticket,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
        type Known = HashMap<(Vec<u8>, usize, u8), Arc<Registry>>;
        static CACHE: OnceLock<Mutex<Known>> = OnceLock::new();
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

pub struct World {
    pub reg: Arc<Registry>,
    masters: Vec<Master>,
    resolver: Resolver,
    admission: Admission,
    acks: Vec<Acknowledger>,
    funds: Funds,
    height: u64,
    /// Requests charged and not yet acknowledged.
    pending: Vec<Grant>,
    /// Ticket to contact, for every request on record.
    contacts: BTreeMap<u32, Hash>,
    acknowledged: BTreeSet<u32>,
    /// Bytes of the receipts on chain.
    pub receipt_bytes: usize,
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
                    kind: Kind::Sealed,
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
            pending: vec![],
            contacts: BTreeMap::new(),
            acknowledged: BTreeSet::new(),
            receipt_bytes: 0,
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
    pub fn roster(&self, ticket: Ticket, policy: &[u8]) -> Roster {
        let members: Vec<_> = self
            .reg
            .epochs
            .iter()
            .map(|e| (e.commitment(), e.publish_ticket(ticket).unwrap()))
            .collect();
        Roster::new(ticket, &members, policy).expect("keys from the registry")
    }
    /// The lowest free ticket, for an owner to request.
    pub fn next_free(&self) -> Result<Ticket, Error> {
        self.resolver
            .next_free(self.reg.tag)
            .ok_or(Error::TicketTaken)
    }
    /// A funded request in the open block. Records the contact beside it.
    pub fn request(&mut self, r: Reservation, contact: Hash) -> Result<(), Error> {
        let funding = self.funds.pay();
        let h = self.height.max(1);
        self.resolver.request(h, &r, &funding, &mut self.funds)?;
        self.contacts.insert(r.ticket.index, contact);
        self.pending.push(Grant {
            reservation: r,
            funding,
        });
        Ok(())
    }
    /// Close the block of requests; the next block carries one quorum
    /// receipt for all of them. Then the validators may answer their owners.
    pub fn acknowledge(&mut self) -> Result<(), Error> {
        let grants = std::mem::take(&mut self.pending);
        if grants.is_empty() {
            return Ok(());
        }
        let h = self.height.max(1);
        let t = self.admission.threshold();
        let acks = self.acks[..t]
            .iter_mut()
            .map(|a| a.ack(&self.admission, &grants, h))
            .collect::<Result<Vec<_>, _>>()?;
        self.acknowledgments += t;
        let tickets: Vec<u32> = grants.iter().map(|g| g.reservation.ticket.index).collect();
        let receipt = Receipt::new(grants, h, acks);
        self.receipt_bytes += receipt.encode().len();
        self.height = h;
        let h = self.block();
        self.resolver.acknowledge(h, &receipt)?;
        self.acknowledged.extend(tickets);
        Ok(())
    }
    /// The contact a validator answers for a ticket: the one on record, once
    /// a quorum has acknowledged the reservation.
    pub fn contact(&self, ticket: u32) -> Option<&Hash> {
        self.contacts
            .get(&ticket)
            .filter(|_| self.acknowledged.contains(&ticket))
    }
    pub fn admit(&mut self, cell: &Cell) -> Result<u32, Error> {
        let h = self.block();
        self.resolver.admit_cell(h, cell)
    }
    /// Close the lane at its deadline and commit that block. Every validator
    /// erases the lane's keys on the decision, before it opens anything.
    pub fn decide(&mut self) -> Result<Decision, Error> {
        self.height = self.height.max(DEADLINE);
        self.resolver.tick(self.height)?;
        self.resolver.commit(self.height)?;
        let d = self.resolver.decision(Kind::Sealed, self.reg.tag.lane())?;
        for (m, e) in self.masters.iter_mut().zip(&self.reg.epochs) {
            let released = m.resolve_tickets(e, &d)?;
            assert!(released.is_none(), "a sealed lane has no release");
        }
        Ok(d)
    }
    /// Whether validator j can no longer derive any key of the lane.
    #[cfg(test)]
    pub fn punctured(&self, j: usize) -> bool {
        let t = Ticket::new(self.reg.tag, self.reg.bits, 0).unwrap();
        self.masters[j].sealed_seed(&self.reg.epochs[j], t).err() == Some(Error::Punctured)
    }
    /// Validator j's private key for a ticket, while the lane is open.
    pub fn ticket_key(&self, j: usize, ticket: Ticket) -> kem::MlKem768KeyPair {
        kem::generate_key_pair(
            *self.masters[j]
                .sealed_seed(&self.reg.epochs[j], ticket)
                .unwrap(),
        )
    }
    /// Validator j's fresh secret for the salts of its answers' round.
    pub fn salt(&self, j: usize) -> Hash {
        sha3_256(&[b"pqtr/frel/sim/answer-salts", &self.reg.secrets[j]])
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
