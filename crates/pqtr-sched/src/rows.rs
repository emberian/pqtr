//! Ticket rows: one commitment across members per ticket.
//!
//! Each member commits its own ticket keys (`tickets`). A sender that checks
//! ticket j's key of n members against n separate trees downloads n sibling
//! paths: `bits` hashes per member, a third as much again as the keys. The
//! key hashes are public, so they can also be committed the other way: per
//! ticket a tree over the members' key hashes (a row), and one tree over
//! the rows. A sender then checks all the keys of its ticket with one path,
//! and a sender that seals to some of the members only with one multiproof
//! inside the row and that same path.
//!
//! The root of the rows is a [RowRecord]. It is derived data: anyone who
//! holds every member's [TicketColumn] (the hashes of its ticket keys, no
//! key) checks each column against the member's registry record and
//! recomputes the record ([TicketRows::derive]). The registry must
//! authenticate the row record as it authenticates a [Commitment]. A sender
//! who seals by a row record trusts that the registry carries the derived
//! one, where a sender who checks each key against its member's tree trusts
//! the registry for the members' records only. A record that names a key
//! hash which the member did not commit is refuted by two hash paths
//! ([RowFraud]). Both ways of building a roster give the same policy
//! digest, so a ciphertext does not say which one its sender used.
use crate::Error;
use crate::policy::{Roster, RosterName};
use crate::schedule::{Commitment, Epoch, LeafOpening, Member, PublicKey, read_path};
use crate::sharing::MAX_X;
use crate::tag::Tag;
use crate::tickets::{
    MAX_TICKET_BITS, Ticket, key_leaf, keys_commitment, read_hashes, seeds_field, single_root,
    write_path, write_ticket_path,
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    Hash, keccak,
    merkle::{self, Path, Tree},
    take,
};

/// One member's place in a row: the member and the hash of its key.
fn row_entry(member: Member, key_hash: &Hash) -> Hash {
    keccak(&[b"pqtr/v2/ticket-row-key", &member.to_le_bytes(), key_hash])
}

/// A row's leaf in the tree of rows: the ticket, the number of members and
/// the root over their entries.
fn row_leaf(j: u32, members: u32, entries: &Hash) -> Hash {
    keccak(&[
        b"pqtr/v2/ticket-row-leaf",
        &j.to_le_bytes(),
        &members.to_le_bytes(),
        entries,
    ])
}

/// The hashes of one member's ticket keys for one tag, with the tag's leaf.
/// It is what a registry needs of a member's table to derive the rows:
/// 32 bytes per ticket in place of a 1,184-byte key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketColumn {
    pub member: Member,
    pub tag: Tag,
    pub bits: u8,
    /// Keccak of each ticket's key, 2^bits of them.
    pub key_hashes: Vec<Hash>,
    /// The seed-hash field of the tag's leaf. For a Sealed tag it is
    /// [crate::sealed_seeds].
    pub seeds: Hash,
    /// The tag's leaf in the member's tree.
    pub slot: Path,
}

impl Epoch {
    pub fn publish_column(&self, tag: Tag) -> Result<TicketColumn, Error> {
        let (index, table) = self.tickets(tag)?;
        Ok(TicketColumn {
            member: self.commitment.member,
            tag,
            bits: table.bits,
            key_hashes: table.keys.iter().map(|k| keccak(&[k])).collect(),
            seeds: table.commitments().0,
            slot: self.tree.path(index).unwrap(),
        })
    }
}

impl TicketColumn {
    /// Keccak only: rebuild the member's key tree from the hashes and open
    /// the tag's leaf. Check against the expected tag and ticket space. A
    /// column of a Sealed tag is taken only from a leaf that commits no seed.
    pub fn verify(&self, c: &Commitment, expected: Tag, bits: u8) -> Result<(), Error> {
        if self.bits != bits || bits > MAX_TICKET_BITS {
            return Err(Error::WrongSlot);
        }
        if self.key_hashes.len() != 1 << bits {
            return Err(Error::InvalidEncoding);
        }
        let leaves = self.key_hashes.iter().zip(0u32..);
        let tree = Tree::new(leaves.map(|(h, j)| key_leaf(j, h)).collect())
            .ok_or(Error::InvalidEncoding)?;
        LeafOpening {
            member: self.member,
            tag: self.tag,
            seed_hash: self.seeds,
            key_hash: keys_commitment(bits, &tree.root()),
            path: self.slot.clone(),
        }
        .verify(c, expected)?;
        seeds_field(expected, &self.seeds)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.bits > MAX_TICKET_BITS || self.key_hashes.len() != 1 << self.bits {
            return Err(Error::InvalidEncoding);
        }
        let mut out = self.member.to_le_bytes().to_vec();
        out.extend(self.tag.encode());
        out.push(self.bits);
        out.extend_from_slice(self.key_hashes.as_flattened());
        out.extend(self.seeds);
        write_path(&mut out, &self.slot)?;
        Ok(out)
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let b = &mut data;
        let read = |b: &mut &[u8]| {
            let member = u32::from_le_bytes(take(b)?);
            let tag = Tag::read(b)?;
            let [bits] = take(b)?;
            if bits > MAX_TICKET_BITS {
                return None;
            }
            let key_hashes = read_hashes(b, 1 << bits)?;
            let seeds = take(b)?;
            let slot = read_path(b)?;
            Some(Self {
                member,
                tag,
                bits,
                key_hashes,
                seeds,
                slot,
            })
        };
        read(b)
            .filter(|_| b.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// The registry's record of a ticketed tag's rows: the members in row
/// order and the root over the rows. Pin it as a [Commitment] is pinned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowRecord {
    pub tag: Tag,
    pub bits: u8,
    /// Ascending and distinct. A member's position in a row is its
    /// position here.
    pub members: Vec<Member>,
    pub root: Hash,
}

impl RowRecord {
    fn valid(&self) -> bool {
        self.bits <= MAX_TICKET_BITS
            && !self.members.is_empty()
            && self.members.len() <= MAX_X
            && self.members.windows(2).all(|p| p[0] < p[1])
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if !self.valid() {
            return Err(Error::InvalidEncoding);
        }
        let mut out = self.tag.encode().to_vec();
        out.push(self.bits);
        out.extend((self.members.len() as u16).to_le_bytes());
        for m in &self.members {
            out.extend(m.to_le_bytes());
        }
        out.extend(self.root);
        Ok(out)
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let b = &mut data;
        let read = |b: &mut &[u8]| {
            let tag = Tag::read(b)?;
            let [bits] = take(b)?;
            let n = u16::from_le_bytes(take(b)?);
            let members = (0..n)
                .map(|_| take(b).map(u32::from_le_bytes))
                .collect::<Option<_>>()?;
            let root = take(b)?;
            Some(Self {
                tag,
                bits,
                members,
                root,
            })
        };
        read(b)
            .filter(|r| b.is_empty() && r.valid())
            .ok_or(Error::InvalidEncoding)
    }
}

/// Every row of one ticketed tag, as whoever serves row openings holds it.
pub struct TicketRows {
    record: RowRecord,
    /// The key hashes, by position and then by ticket.
    columns: Vec<Vec<Hash>>,
    tree: Tree,
}

impl TicketRows {
    /// Check every column against its member's record and build the rows.
    /// This is the registry's computation; it needs no key.
    pub fn derive(
        tag: Tag,
        bits: u8,
        columns: &[(Commitment, TicketColumn)],
    ) -> Result<Self, Error> {
        let members: Vec<Member> = columns.iter().map(|(c, _)| c.member).collect();
        let record = RowRecord {
            tag,
            bits,
            members,
            root: [0; 32],
        };
        if !record.valid() {
            return Err(Error::InvalidAccess);
        }
        for (c, column) in columns {
            column.verify(c, tag, bits)?;
        }
        let columns = columns.iter().map(|(_, c)| c.key_hashes.clone()).collect();
        Self::build(record, columns)
    }

    /// The rows over columns taken as given.
    fn build(mut record: RowRecord, columns: Vec<Vec<Hash>>) -> Result<Self, Error> {
        let n = record.members.len() as u32;
        let leaves = (0..1u32 << record.bits)
            .map(|j| row_leaf(j, n, &Self::entries(&record.members, &columns, j).root()))
            .collect();
        let tree = Tree::new(leaves).ok_or(Error::InvalidAccess)?;
        record.root = tree.root();
        Ok(Self {
            record,
            columns,
            tree,
        })
    }

    /// The tree over one row's entries.
    fn entries(members: &[Member], columns: &[Vec<Hash>], j: u32) -> Tree {
        let row = members.iter().zip(columns);
        Tree::new(row.map(|(m, c)| row_entry(*m, &c[j as usize])).collect()).unwrap()
    }

    pub fn record(&self) -> &RowRecord {
        &self.record
    }

    fn check(&self, ticket: Ticket) -> Result<(), Error> {
        if ticket.tag != self.record.tag || ticket.bits != self.record.bits || !ticket.valid() {
            return Err(Error::WrongSlot);
        }
        Ok(())
    }

    /// Open one ticket's row for the members at `keys` (position in the
    /// record's member list, and that member's key for the ticket),
    /// ascending by position. Refuses a key that is not the row's.
    pub fn open(&self, ticket: Ticket, keys: &[(u16, PublicKey)]) -> Result<RowOpening, Error> {
        self.check(ticket)?;
        let j = ticket.index;
        for (p, key) in keys {
            let column = self
                .columns
                .get(usize::from(*p))
                .ok_or(Error::WrongMember)?;
            if column[j as usize] != keccak(&[key]) {
                return Err(Error::KeyMismatch);
            }
        }
        let positions: Vec<u32> = keys.iter().map(|(p, _)| u32::from(*p)).collect();
        let entries = Self::entries(&self.record.members, &self.columns, j);
        Ok(RowOpening {
            ticket,
            keys: keys.to_vec(),
            inner: entries.multiproof(&positions).ok_or(Error::InvalidAccess)?,
            path: self.tree.path(j).unwrap().siblings,
        })
    }

    /// One member's entry in one row, for [RowFraud].
    pub fn entry(&self, ticket: Ticket, position: u16) -> Result<RowEntry, Error> {
        self.check(ticket)?;
        let j = ticket.index;
        let column = self
            .columns
            .get(usize::from(position))
            .ok_or(Error::WrongMember)?;
        let entries = Self::entries(&self.record.members, &self.columns, j);
        Ok(RowEntry {
            ticket,
            position,
            key_hash: column[j as usize],
            inner: entries.path(u32::from(position)).unwrap().siblings,
            path: self.tree.path(j).unwrap().siblings,
        })
    }
}

/// The root over a row in which the given entries sit, by multiproof.
fn row_root(
    record: &RowRecord,
    ticket: Ticket,
    entries: &[(u32, Hash)],
    inner: &[Hash],
    path: &[Hash],
) -> Result<Hash, Error> {
    if ticket.tag != record.tag || ticket.bits != record.bits || !ticket.valid() {
        return Err(Error::WrongSlot);
    }
    let n = record.members.len() as u32;
    let row = merkle::multiproof_root(n, entries, inner).ok_or(Error::WrongRoot)?;
    single_root(
        ticket.bits,
        ticket.index,
        row_leaf(ticket.index, n, &row),
        path,
    )
}

/// The keys of one ticket for some or all members, with one multiproof in
/// the ticket's row and the row's path. A sender must check it before it
/// seals ([Roster::ticketed_row]), for the reason given at
/// [crate::PublishedTicketKey].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowOpening {
    pub ticket: Ticket,
    /// Position in the record's member list and key, ascending.
    pub keys: Vec<(u16, PublicKey)>,
    /// Multiproof of the opened entries in the row.
    pub inner: Vec<Hash>,
    /// Sibling path of the row, `bits` hashes.
    pub path: Vec<Hash>,
}

impl RowOpening {
    /// Keccak paths plus libcrux key validation, against the expected
    /// ticket and the pinned record.
    pub fn verify(&self, record: &RowRecord, expected: Ticket) -> Result<(), Error> {
        if self.ticket != expected {
            return Err(Error::WrongSlot);
        }
        let entries = self
            .keys
            .iter()
            .map(|(p, key)| {
                let member = record.members.get(usize::from(*p))?;
                Some((u32::from(*p), row_entry(*member, &keccak(&[key]))))
            })
            .collect::<Option<Vec<_>>>()
            .ok_or(Error::WrongMember)?;
        if row_root(record, expected, &entries, &self.inner, &self.path)? != record.root {
            return Err(Error::WrongRoot);
        }
        if self
            .keys
            .iter()
            .any(|(_, key)| !kem::validate_public_key(&(*key).into()))
        {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }

    /// The positions are left out when every member's key is there.
    pub fn encode(&self, members: usize) -> Result<Vec<u8>, Error> {
        let (k, hashes) = (self.keys.len(), self.inner.len());
        if k == 0 || k > members || members > MAX_X || hashes > MAX_X {
            return Err(Error::InvalidEncoding);
        }
        let mut out = self.ticket.encode().to_vec();
        out.extend((members as u16).to_le_bytes());
        out.extend((k as u16).to_le_bytes());
        if k < members {
            for (p, _) in &self.keys {
                out.extend(p.to_le_bytes());
            }
        }
        for (_, key) in &self.keys {
            out.extend(key);
        }
        out.extend((hashes as u16).to_le_bytes());
        out.extend_from_slice(self.inner.as_flattened());
        write_ticket_path(&mut out, self.ticket.bits, &self.path)?;
        Ok(out)
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let b = &mut data;
        let read = |b: &mut &[u8]| {
            let ticket = Ticket::read(b)?;
            let members = u16::from_le_bytes(take(b)?);
            let k = u16::from_le_bytes(take(b)?);
            if k == 0 || k > members {
                return None;
            }
            let positions: Vec<u16> = if k < members {
                (0..k)
                    .map(|_| take(b).map(u16::from_le_bytes))
                    .collect::<Option<_>>()?
            } else {
                (0..k).collect()
            };
            if positions.windows(2).any(|p| p[0] >= p[1])
                || positions[positions.len() - 1] >= members
            {
                return None;
            }
            let keys = positions
                .into_iter()
                .map(|p| Some((p, take(b)?)))
                .collect::<Option<_>>()?;
            let hashes = u16::from_le_bytes(take(b)?);
            let inner = read_hashes(b, usize::from(hashes))?;
            let path = read_hashes(b, usize::from(ticket.bits))?;
            Some(Self {
                ticket,
                keys,
                inner,
                path,
            })
        };
        read(b)
            .filter(|_| b.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

impl Roster {
    /// The keys of one reserved ticket from a row opening. `commitments`
    /// are the registry records of the opened members, in the opening's
    /// order. One failure refuses the whole roster.
    pub fn ticketed_row(
        record: &RowRecord,
        opening: &RowOpening,
        ticket: Ticket,
        commitments: &[Commitment],
    ) -> Result<Self, Error> {
        opening.verify(record, ticket)?;
        if commitments.len() != opening.keys.len() {
            return Err(Error::InvalidAccess);
        }
        let slot = ticket.tag.slot;
        let checked = opening.keys.iter().zip(commitments).map(|((p, key), c)| {
            if record.members[usize::from(*p)] != c.member {
                return Err(Error::WrongMember);
            }
            if c.chain_id != slot.chain_id || c.epoch != slot.epoch {
                return Err(Error::WrongSlot);
            }
            Ok((c, key, Some(ticket)))
        });
        Self::build(RosterName::Ticket(ticket), commitments.len(), checked)
    }
}

/// One member's entry in one row: the key hash the record gives that member
/// for that ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowEntry {
    pub ticket: Ticket,
    pub position: u16,
    pub key_hash: Hash,
    /// Sibling path of the entry in the row.
    pub inner: Vec<Hash>,
    /// Sibling path of the row, `bits` hashes.
    pub path: Vec<Hash>,
}

impl RowEntry {
    /// The member named, if the entry is in the record.
    pub fn verify(&self, record: &RowRecord) -> Result<Member, Error> {
        let member = *record
            .members
            .get(usize::from(self.position))
            .ok_or(Error::WrongMember)?;
        let entry = (u32::from(self.position), row_entry(member, &self.key_hash));
        if row_root(record, self.ticket, &[entry], &self.inner, &self.path)? != record.root {
            return Err(Error::WrongRoot);
        }
        Ok(member)
    }
}

/// A row record that gives a member a key hash which the member's own tree
/// does not hold for that ticket: the record is not the derived one. Two
/// Keccak paths, no key. It speaks against whoever authenticated the
/// record, not against the member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowFraud {
    pub entry: RowEntry,
    /// The key hash the member committed for the ticket, with its path in
    /// the member's key tree, the seed-hash field of the tag's leaf and
    /// the leaf's path.
    pub key_hash: Hash,
    pub key_path: Vec<Hash>,
    pub seeds: Hash,
    pub slot: Path,
}

impl RowFraud {
    /// From a row entry and the key the member published for the ticket.
    pub fn new(entry: RowEntry, key: &crate::PublishedTicketKey) -> Self {
        Self {
            entry,
            key_hash: keccak(&[&key.key]),
            key_path: key.path.clone(),
            seeds: key.seeds,
            slot: key.slot.clone(),
        }
    }

    /// `c` is the registry record of the member the entry names.
    pub fn verify(&self, record: &RowRecord, c: &Commitment) -> Result<(), Error> {
        let t = self.entry.ticket;
        if self.entry.verify(record)? != c.member {
            return Err(Error::WrongMember);
        }
        let leaf = key_leaf(t.index, &self.key_hash);
        let root = single_root(t.bits, t.index, leaf, &self.key_path)?;
        LeafOpening {
            member: c.member,
            tag: t.tag,
            seed_hash: self.seeds,
            key_hash: keys_commitment(t.bits, &root),
            path: self.slot.clone(),
        }
        .verify(c, t.tag)?;
        if self.key_hash == self.entry.key_hash {
            return Err(Error::NotFraud);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let e = &self.entry;
        if e.inner.len() > 16 {
            return Err(Error::InvalidEncoding);
        }
        let mut out = e.ticket.encode().to_vec();
        out.extend(e.position.to_le_bytes());
        out.extend(e.key_hash);
        out.push(e.inner.len() as u8);
        out.extend_from_slice(e.inner.as_flattened());
        write_ticket_path(&mut out, e.ticket.bits, &e.path)?;
        out.extend(self.key_hash);
        write_ticket_path(&mut out, e.ticket.bits, &self.key_path)?;
        out.extend(self.seeds);
        write_path(&mut out, &self.slot)?;
        Ok(out)
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let b = &mut data;
        let read = |b: &mut &[u8]| {
            let ticket = Ticket::read(b)?;
            let position = u16::from_le_bytes(take(b)?);
            let entry_hash = take(b)?;
            let [depth] = take(b)?;
            if depth > 16 {
                return None;
            }
            let inner = read_hashes(b, usize::from(depth))?;
            let bits = usize::from(ticket.bits);
            let path = read_hashes(b, bits)?;
            let key_hash = take(b)?;
            let key_path = read_hashes(b, bits)?;
            let seeds = take(b)?;
            let slot = read_path(b)?;
            Some(Self {
                entry: RowEntry {
                    ticket,
                    position,
                    key_hash: entry_hash,
                    inner,
                    path,
                },
                key_hash,
                key_path,
                seeds,
                slot,
            })
        };
        read(b)
            .filter(|_| b.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Access, Formula, Master, Slot};

    const TAG: Tag = Tag::round(Slot {
        chain_id: 3,
        epoch: 4,
        round: 9,
        outcome: 0,
    });
    const BITS: u8 = 3;

    /// A registry that carries a record which is not the derived one: at
    /// one ticket, one member's key hash is a key of the attacker's. A
    /// sender that seals by that record gives the member's share to the
    /// attacker. The record is refuted by the member's own key path, and
    /// the derived record is refuted by nothing.
    #[test]
    fn a_record_that_is_not_derived_is_refuted() {
        let masters: Vec<Master> = (0..4).map(|_| Master::generate().unwrap()).collect();
        let epochs: Vec<Epoch> = masters
            .iter()
            .zip(10u32..)
            .map(|(m, id)| m.commit_ticketed(id, &[], &[(TAG, BITS)]).unwrap())
            .collect();
        let columns: Vec<(Commitment, TicketColumn)> = epochs
            .iter()
            .map(|e| (e.commitment(), e.publish_column(TAG).unwrap()))
            .collect();
        let honest = TicketRows::derive(TAG, BITS, &columns).unwrap();
        let ticket = Ticket::new(TAG, BITS, 5).unwrap();
        let victim = 2u16;
        let planted = *kem::generate_key_pair([7; 64]).pk();
        let mut forged = honest.columns.clone();
        forged[usize::from(victim)][5] = keccak(&[&planted]);
        let forged = TicketRows::build(honest.record.clone(), forged).unwrap();
        assert_ne!(forged.record().root, honest.record().root);

        // The forged record opens a row with the planted key in it.
        let commitments: Vec<Commitment> = epochs.iter().map(Epoch::commitment).collect();
        let published: Vec<_> = epochs
            .iter()
            .map(|e| e.publish_ticket(ticket).unwrap())
            .collect();
        let mut keys: Vec<(u16, PublicKey)> = published
            .iter()
            .map(|p| p.key)
            .zip(0u16..)
            .map(|(k, p)| (p, k))
            .collect();
        assert_eq!(forged.open(ticket, &keys).err(), Some(Error::KeyMismatch));
        keys[usize::from(victim)].1 = planted;
        let opening = forged.open(ticket, &keys).unwrap();
        assert_eq!(opening.verify(forged.record(), ticket), Ok(()));
        assert_eq!(
            opening.verify(honest.record(), ticket),
            Err(Error::WrongRoot)
        );
        let roster = Roster::ticketed_row(forged.record(), &opening, ticket, &commitments).unwrap();
        let access = Access::new(vec![roster], &Formula::roster(0, 3, 4)).unwrap();
        // Releases of the three others do not regenerate the victim's
        // policy key, and the victim's own release misses it.
        let ct = access.encrypt(b"", b"bid").unwrap();
        let release = masters[usize::from(victim)]
            .ticket_release(&epochs[usize::from(victim)], TAG, &[5])
            .unwrap();
        assert_eq!(
            access.decrypt(b"", &ct, std::slice::from_ref(&release)),
            Err(Error::KeyMismatch)
        );

        // The evidence: the record's entry against the member's own path.
        let entry = forged.entry(ticket, victim).unwrap();
        let own = &published[usize::from(victim)];
        let c = commitments[usize::from(victim)];
        let fraud = RowFraud::new(entry.clone(), own);
        assert_eq!(fraud.verify(forged.record(), &c), Ok(()));
        assert_eq!(RowFraud::decode(&fraud.encode().unwrap()).unwrap(), fraud);
        assert!(RowFraud::decode(&fraud.encode().unwrap()[1..]).is_err());
        // Against the derived record the forged entry is in no row.
        assert_eq!(fraud.verify(honest.record(), &c), Err(Error::WrongRoot));
        // The derived record is not refuted: its entry is the member's.
        let good = RowFraud::new(honest.entry(ticket, victim).unwrap(), own);
        assert_eq!(good.verify(honest.record(), &c), Err(Error::NotFraud));
        // Another member's record, another ticket's key, another position.
        assert_eq!(
            fraud.verify(forged.record(), &commitments[1]),
            Err(Error::WrongMember)
        );
        let neighbour = epochs[usize::from(victim)]
            .publish_ticket(Ticket::new(TAG, BITS, 4).unwrap())
            .unwrap();
        assert_eq!(
            RowFraud::new(entry.clone(), &neighbour).verify(forged.record(), &c),
            Err(Error::WrongRoot)
        );
        let mut moved = fraud.clone();
        moved.entry.position = 1;
        assert!(moved.verify(forged.record(), &c).is_err());
        // Another member's genuine key path refutes nothing about this
        // member's entry, in the derived record or in the forged one.
        let crossed = RowFraud::new(honest.entry(ticket, victim).unwrap(), &published[1]);
        assert_eq!(
            crossed.verify(honest.record(), &commitments[1]),
            Err(Error::WrongMember)
        );
        // A row whose committed "key" is no ML-KEM key opens, and is
        // refused for that.
        let junk = [0xffu8; 1184];
        let mut bad = honest.columns.clone();
        bad[0][5] = keccak(&[&junk]);
        let bad = TicketRows::build(honest.record.clone(), bad).unwrap();
        let mut keys: Vec<(u16, PublicKey)> = published
            .iter()
            .map(|p| p.key)
            .zip(0u16..)
            .map(|(k, p)| (p, k))
            .collect();
        keys[0].1 = junk;
        let opening = bad.open(ticket, &keys).unwrap();
        assert_eq!(opening.verify(bad.record(), ticket), Err(Error::InvalidKey));
        // An entry of an untouched position is the member's own too.
        let other = RowFraud::new(forged.entry(ticket, 1).unwrap(), &published[1]);
        assert_eq!(
            other.verify(forged.record(), &commitments[1]),
            Err(Error::NotFraud)
        );
    }
}
