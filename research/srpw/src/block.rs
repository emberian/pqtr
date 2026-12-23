//! The key part of block B[n+2] for construction S, the void rule, and who
//! pays for a void (docs/horizon/01-mempool.md §3.4).
//!
//! For each seen ticket of the block the key part carries one of two
//! things. *Opened*: the ciphertext's tape, from which every validator
//! rebuilds the whole ciphertext, every member's wrap included, and reads
//! the plaintext, with no key ([Committee::reopen]). *Void*: a mark. A key
//! part with any void also carries, once, the slot's key set: exactly t
//! valid releases for the block, which every validator checks against the
//! committee and with which it confirms that each voided ciphertext fails
//! to open. A void the key set does not confirm makes the key part invalid,
//! so a builder cannot pass a good ciphertext off as bad; a key set without
//! a void is refused too, so the bytes of a key set are always some voided
//! ticket's.
//!
//! The verdict is a function of the ciphertext ([crate::Combined::open]),
//! so the key set the builder chose decides nothing: every set of t valid
//! keys gives the same verdicts. One key set serves every ticket of the
//! block, so the bytes a void forces are bounded per slot, whatever the
//! number of tickets spoiled.
//!
//! Who pays ([settle]). Every ticket reserves, beside its own gas, the gas
//! of one key set at the calldata price. In B[n+2] the key set's gas is
//! taken from the reservations of the voided tickets in equal parts (the
//! remainder one unit each to the lowest voided tickets) and every other
//! reservation is returned. A sender whose ciphertext opens pays nothing
//! for the key set, whatever others did; the spoilers together pay exactly
//! what the key set costs.
use crate::{Committee, Error, Hash, Release};
use std::collections::BTreeMap;

/// The transactions a key part opens, in ticket order: None for a void.
pub type Opened = Vec<(u32, Option<Vec<u8>>)>;

/// What the key part says of one seen ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Opened { ticket: u32, tape: Vec<u8> },
    Void { ticket: u32 },
}

impl Entry {
    pub fn ticket(&self) -> u32 {
        match self {
            Self::Opened { ticket, .. } | Self::Void { ticket } => *ticket,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPart {
    /// One entry per seen ticket, in ticket order.
    pub entries: Vec<Entry>,
    /// Exactly t releases for the block, present exactly when an entry is
    /// void.
    pub keys: Option<Vec<Release>>,
}

/// Why a validator refuses a key part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// The entries are not the seen tickets in ticket order.
    Tickets,
    /// This ticket's tape does not rebuild its ciphertext.
    Opened(u32),
    /// A void with no key set.
    VoidWithoutKeys,
    /// A key set with no void.
    KeysWithoutVoid,
    /// The key set does not hold exactly t releases.
    KeyCount,
    /// The key set is not t distinct valid releases for the block.
    Keys(Error),
    /// The key set opens this voided ciphertext.
    NotVoid(u32),
}

/// Bytes of one release in a key set: member (2 bytes) and the 4-bit-packed key.
pub fn release_len(c: &Committee) -> usize {
    2 + c.setup.k * crate::ring::D * 4 / 8
}

impl KeyPart {
    /// ticket:u32 || 0 || tape, or ticket:u32 || 1, per entry; then the key
    /// set as count:u16 || (member:u16 || key) per release.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = (self.entries.len() as u32).to_le_bytes().to_vec();
        for e in &self.entries {
            out.extend(e.ticket().to_le_bytes());
            match e {
                Entry::Opened { tape, .. } => {
                    out.push(0);
                    out.extend(tape);
                }
                Entry::Void { .. } => out.push(1),
            }
        }
        let keys = self.keys.as_deref().unwrap_or(&[]);
        out.extend((keys.len() as u16).to_le_bytes());
        for r in keys {
            out.extend((r.member as u16).to_le_bytes());
            out.extend(&r.bytes);
        }
        out
    }

    /// Bytes of the key set alone.
    pub fn key_set_len(&self) -> usize {
        self.keys
            .as_deref()
            .map_or(0, |k| k.iter().map(|r| 2 + r.bytes.len()).sum())
    }
}

impl Committee<'_> {
    /// The builder's key part for the seen tickets `cts` (ticket order) of
    /// the block `id`, from whatever releases it holds: at least t valid
    /// ones, or the slot follows the refusal rule.
    pub fn key_part(
        &self,
        id: &Hash,
        cts: &[(u32, &[u8])],
        releases: &[Release],
    ) -> Result<KeyPart, Error> {
        let valid: Vec<&Release> = releases
            .iter()
            .filter(|r| self.check(id, r).is_ok())
            .collect();
        let mut chosen: Vec<Release> = Vec::with_capacity(self.t);
        for r in valid {
            if chosen.len() < self.t && chosen.iter().all(|c| c.member != r.member) {
                chosen.push(r.clone());
            }
        }
        let key = self.combine(id, &chosen)?;
        let entries: Vec<Entry> = cts
            .iter()
            .map(|&(ticket, ct)| match key.open(ct) {
                Ok((tape, _)) => Entry::Opened { ticket, tape },
                Err(_) => Entry::Void { ticket },
            })
            .collect();
        let void = entries.iter().any(|e| matches!(e, Entry::Void { .. }));
        Ok(KeyPart {
            entries,
            keys: void.then_some(chosen),
        })
    }

    /// The validator's check of a key part: the transactions it opens, in
    /// ticket order, None for a void.
    pub fn check_key_part(
        &self,
        id: &Hash,
        cts: &[(u32, &[u8])],
        part: &KeyPart,
    ) -> Result<Opened, Invalid> {
        if part.entries.len() != cts.len()
            || part
                .entries
                .iter()
                .zip(cts)
                .any(|(e, (t, _))| e.ticket() != *t)
        {
            return Err(Invalid::Tickets);
        }
        let void = part.entries.iter().any(|e| matches!(e, Entry::Void { .. }));
        let key = match (&part.keys, void) {
            (None, true) => return Err(Invalid::VoidWithoutKeys),
            (Some(_), false) => return Err(Invalid::KeysWithoutVoid),
            (None, false) => None,
            (Some(keys), true) => {
                if keys.len() != self.t {
                    return Err(Invalid::KeyCount);
                }
                Some(self.combine(id, keys).map_err(Invalid::Keys)?)
            }
        };
        let mut out = Vec::with_capacity(cts.len());
        for (e, &(ticket, ct)) in part.entries.iter().zip(cts) {
            match e {
                Entry::Opened { tape, .. } => {
                    let tx = self
                        .reopen(id, ct, tape)
                        .map_err(|_| Invalid::Opened(ticket))?;
                    out.push((ticket, Some(tx)));
                }
                Entry::Void { .. } => {
                    let key = key.as_ref().expect("a void has a key set");
                    if key.open(ct).is_ok() {
                        return Err(Invalid::NotVoid(ticket));
                    }
                    out.push((ticket, None));
                }
            }
        }
        Ok(out)
    }

    /// The gas every ticket reserves for a key set: its bytes at the
    /// calldata price.
    pub fn key_set_reservation(&self, gas_per_byte: u64) -> u64 {
        (2 + self.t * release_len(self)) as u64 * gas_per_byte
    }
}

/// What one ticket's key-set reservation comes to in B[n+2].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settled {
    pub charged: u64,
    pub refunded: u64,
}

/// Settle every seen ticket's key-set reservation (`reserved` each) for a
/// checked key part whose key set cost `cost` gas.
pub fn settle(part: &KeyPart, reserved: u64, cost: u64) -> BTreeMap<u32, Settled> {
    let voided: Vec<u32> = part
        .entries
        .iter()
        .filter(|e| matches!(e, Entry::Void { .. }))
        .map(Entry::ticket)
        .collect();
    let (each, rest) = match voided.len() as u64 {
        0 => (0, 0),
        v => (cost / v, cost % v),
    };
    part.entries
        .iter()
        .map(|e| {
            let t = e.ticket();
            let charged = match voided.iter().position(|&v| v == t) {
                Some(i) => each + u64::from((i as u64) < rest),
                None => 0,
            };
            (
                t,
                Settled {
                    charged,
                    refunded: reserved - charged,
                },
            )
        })
        .collect()
}
