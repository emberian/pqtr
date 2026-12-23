//! Rosters and monotone access formulas, and linear secret sharing over
//! them. Each threshold gate with k of c children shares its secret with a
//! fresh degree k-1 polynomial per limb at x = 1..c; a child gate shares
//! what it receives. The root receives the message key.
use crate::index::CodeIndex;
use crate::tag::Tag;
use crate::tickets::{PublishedTicketKey, Ticket};
use crate::{
    Error,
    schedule::{Commitment, Member, PublicKey, PublishedKey},
    sharing::{self, MAX_X, Word},
};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, keccak};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const MAX_DEPTH: usize = 32;
const MAX_LEAVES: usize = 1 << 16;

pub(crate) struct Recipient {
    pub(crate) commitment: Commitment,
    pub(crate) key: kem::MlKem768PublicKey,
    pub(crate) key_hash: Hash,
    /// The ticket whose key this is, for a ticketed or indexed roster.
    pub(crate) ticket: Option<Ticket>,
}

/// What a roster's keys are, as a header names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterName {
    /// One key per member for the tag.
    Tag(Tag),
    /// Every member's key for one ticket of a ticketed tag.
    Ticket(Ticket),
    /// Every member's key for its own leaf of the tag's ticket space, as
    /// the code index over GF(2^bits) selects it for the identity `id`
    /// ([crate::CodeIndex]).
    Indexed { tag: Tag, bits: u8, id: Hash },
}

impl RosterName {
    pub fn tag(&self) -> Tag {
        match *self {
            Self::Tag(t) | Self::Indexed { tag: t, .. } => t,
            Self::Ticket(t) => t.tag,
        }
    }
    /// On the wire: a tag (41 bytes, first byte below 0x40); a ticket (46
    /// bytes, first byte 0x80 | kind); an indexed name, 0x40 | kind, slot,
    /// bits, id (74 bytes).
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Tag(t) => t.encode().to_vec(),
            Self::Ticket(t) => t.encode().to_vec(),
            Self::Indexed { tag, bits, id } => {
                let mut out = tag.encode().to_vec();
                out[0] |= 0x40;
                out.push(*bits);
                out.extend(id);
                out
            }
        }
    }
    pub(crate) fn read(b: &mut &[u8]) -> Option<Self> {
        let first = *b.first()?;
        if first & 0x80 != 0 {
            return Ticket::read(b).map(Self::Ticket);
        }
        if first & 0x40 == 0 {
            return Tag::read(b).map(Self::Tag);
        }
        let [kind] = pqtr_core::take(b)?;
        let slot = pqtr_core::Slot::decode(&pqtr_core::take::<{ pqtr_core::Slot::LEN }>(b)?)?;
        let tag = Tag::new(crate::Kind::from_u8(kind ^ 0x40)?, slot);
        let [bits] = pqtr_core::take(b)?;
        let id = pqtr_core::take(b)?;
        (crate::index::MIN_FIELD_BITS..=crate::index::MAX_FIELD_BITS)
            .contains(&bits)
            .then_some(Self::Indexed { tag, bits, id })
    }
}

/// One registry's members for one tag, for one ticket of a ticketed tag,
/// or for each member's code-indexed leaf of a ticketed tag, with keys
/// checked against their registry records. Different rosters may use
/// different slots, chains and registries; nothing is shared between them.
pub struct Roster {
    pub(crate) tag: Tag,
    pub(crate) name: RosterName,
    pub(crate) members: Vec<Recipient>,
}

impl Roster {
    /// Each pair is (authenticated registry record, untrusted key opening).
    pub fn new(tag: impl Into<Tag>, members: &[(Commitment, PublishedKey)]) -> Result<Self, Error> {
        let tag = tag.into();
        let checked = members.iter().map(|(c, p)| {
            p.verify(c, tag)?;
            Ok((c, &p.key, None))
        });
        Self::build(RosterName::Tag(tag), members.len(), checked)
    }

    /// The members' keys for one reserved ticket. Every key is checked
    /// against its member's record; one failure refuses the whole roster,
    /// so a sender never seals to a roster that a wrong answer has shaped.
    pub fn ticketed(
        ticket: Ticket,
        members: &[(Commitment, PublishedTicketKey)],
    ) -> Result<Self, Error> {
        let checked = members.iter().map(|(c, p)| {
            p.verify(c, ticket)?;
            Ok((c, &p.key, Some(ticket)))
        });
        Self::build(RosterName::Ticket(ticket), members.len(), checked)
    }

    /// The members' keys for the identity `id` of a ticketed tag under the
    /// code index: the member at position i holds its key for ticket
    /// `code.index(id, i)`. `members` is the whole committee in the order
    /// that gives the points, so its length is the index's committee size.
    /// Every key is checked against its member's record for that ticket.
    pub fn indexed(
        tag: Tag,
        code: &CodeIndex,
        id: &Hash,
        members: &[(Commitment, PublishedTicketKey)],
    ) -> Result<Self, Error> {
        if members.len() != code.members() {
            return Err(Error::InvalidAccess);
        }
        let vector = code.vector(id);
        let checked = members.iter().zip(vector).map(|((c, p), y)| {
            let ticket = Ticket::new(tag, code.bits(), y)?;
            p.verify(c, ticket)?;
            Ok((c, &p.key, Some(ticket)))
        });
        let name = RosterName::Indexed {
            tag,
            bits: code.bits(),
            id: *id,
        };
        Self::build(name, members.len(), checked)
    }

    pub(crate) fn build<'a>(
        name: RosterName,
        n: usize,
        members: impl Iterator<Item = Result<(&'a Commitment, &'a PublicKey, Option<Ticket>), Error>>,
    ) -> Result<Self, Error> {
        if n == 0 || n > MAX_X {
            return Err(Error::InvalidAccess);
        }
        let mut ids = BTreeSet::new();
        let mut out = Vec::with_capacity(n);
        for m in members {
            let (c, key, ticket) = m?;
            if !ids.insert(c.member) {
                return Err(Error::InvalidAccess);
            }
            out.push(Recipient {
                commitment: *c,
                key: (*key).into(),
                key_hash: keccak(&[key]),
                ticket,
            });
        }
        Ok(Self {
            tag: name.tag(),
            name,
            members: out,
        })
    }

    pub fn tag(&self) -> Tag {
        self.tag
    }
    /// The ticket this roster is sealed to, if it is one ticket's roster.
    pub fn ticket(&self) -> Option<Ticket> {
        match self.name {
            RosterName::Ticket(t) => Some(t),
            _ => None,
        }
    }
    /// What this roster's keys are.
    pub fn name(&self) -> RosterName {
        self.name
    }
    pub fn len(&self) -> usize {
        self.members.len()
    }
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
    pub fn member(&self, position: usize) -> Option<Member> {
        self.members.get(position).map(|r| r.commitment.member)
    }
}

/// A monotone formula of threshold gates over roster positions. A member
/// may appear at several leaves; one release opens all of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Formula {
    Member { roster: usize, position: usize },
    Threshold { k: usize, children: Vec<Formula> },
}

impl Formula {
    pub fn member(roster: usize, position: usize) -> Self {
        Self::Member { roster, position }
    }
    pub fn threshold(k: usize, children: Vec<Formula>) -> Self {
        Self::Threshold { k, children }
    }
    pub fn all(children: Vec<Formula>) -> Self {
        Self::Threshold {
            k: children.len(),
            children,
        }
    }
    pub fn any(children: Vec<Formula>) -> Self {
        Self::Threshold { k: 1, children }
    }
    /// k of the first n positions of one roster, in roster order.
    pub fn roster(roster: usize, k: usize, n: usize) -> Self {
        Self::threshold(k, (0..n).map(|p| Self::member(roster, p)).collect())
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Child {
    Gate(usize),
    Leaf(usize),
}

pub(crate) struct Gate {
    pub(crate) k: usize,
    pub(crate) children: Vec<Child>,
}

/// Gates in preorder, so every parent precedes its children; gate 0 is the
/// root. Leaves in preorder; leaf l owns wrap l on the wire.
pub(crate) struct Compiled {
    pub(crate) gates: Vec<Gate>,
    pub(crate) leaves: Vec<(usize, usize)>,
    pub(crate) encoding: Vec<u8>,
}

/// For each gate used, its chosen children with their coordinates.
pub(crate) struct Plan {
    chosen: Vec<Vec<(u16, Child)>>,
    pub(crate) leaves: Vec<usize>,
}

impl Compiled {
    pub(crate) fn new(formula: &Formula, sizes: &[usize]) -> Result<Self, Error> {
        let root = match formula {
            Formula::Member { .. } => Formula::any(vec![formula.clone()]),
            f => f.clone(),
        };
        let mut c = Self {
            gates: Vec::new(),
            leaves: Vec::new(),
            encoding: Vec::new(),
        };
        c.add(&root, sizes, 0)?;
        Ok(c)
    }

    fn add(&mut self, f: &Formula, sizes: &[usize], depth: usize) -> Result<Child, Error> {
        match f {
            Formula::Member { roster, position } => {
                if sizes.get(*roster).is_none_or(|&n| *position >= n)
                    || self.leaves.len() >= MAX_LEAVES
                {
                    return Err(Error::InvalidAccess);
                }
                self.encoding.push(0);
                self.encoding.extend((*roster as u16).to_le_bytes());
                self.encoding.extend((*position as u16).to_le_bytes());
                self.leaves.push((*roster, *position));
                Ok(Child::Leaf(self.leaves.len() - 1))
            }
            Formula::Threshold { k, children } => {
                if depth >= MAX_DEPTH || !(1..=children.len()).contains(k) || children.len() > MAX_X
                {
                    return Err(Error::InvalidAccess);
                }
                self.encoding.push(1);
                self.encoding.extend((*k as u16).to_le_bytes());
                self.encoding.extend((children.len() as u16).to_le_bytes());
                let g = self.gates.len();
                self.gates.push(Gate {
                    k: *k,
                    children: Vec::new(),
                });
                let kids = children
                    .iter()
                    .map(|c| self.add(c, sizes, depth + 1))
                    .collect::<Result<_, _>>()?;
                self.gates[g].children = kids;
                Ok(Child::Gate(g))
            }
        }
    }

    /// One share per leaf. `coeffs(g, m)` returns the m nonconstant
    /// coefficients of gate g.
    pub(crate) fn distribute(
        &self,
        key: &Word,
        coeffs: &mut dyn FnMut(usize, usize) -> Zeroizing<Vec<Word>>,
    ) -> Result<Zeroizing<Vec<Word>>, Error> {
        let mut secrets = Zeroizing::new(vec![[0u8; 32]; self.gates.len()]);
        let mut out = Zeroizing::new(vec![[0u8; 32]; self.leaves.len()]);
        secrets[0] = *key;
        for (g, gate) in self.gates.iter().enumerate() {
            let shares = sharing::split(&secrets[g], &coeffs(g, gate.k - 1), gate.children.len())?;
            for (child, share) in gate.children.iter().zip(shares.iter()) {
                match *child {
                    Child::Gate(h) => secrets[h] = *share,
                    Child::Leaf(l) => out[l] = *share,
                }
            }
        }
        Ok(out)
    }

    /// The first k satisfied children of every gate on the way down from
    /// the root, given which leaves are available; None if unsatisfied.
    pub(crate) fn plan(&self, have: &[bool]) -> Option<Plan> {
        let mut ok = vec![false; self.gates.len()];
        let sat = |c: &Child, ok: &[bool]| match *c {
            Child::Gate(h) => ok[h],
            Child::Leaf(l) => have[l],
        };
        for g in (0..self.gates.len()).rev() {
            let gate = &self.gates[g];
            ok[g] = gate.children.iter().filter(|c| sat(c, &ok)).count() >= gate.k;
        }
        if !ok[0] {
            return None;
        }
        let mut plan = Plan {
            chosen: (0..self.gates.len()).map(|_| Vec::new()).collect(),
            leaves: Vec::new(),
        };
        let mut stack = vec![0];
        while let Some(g) = stack.pop() {
            let gate = &self.gates[g];
            for (i, c) in gate.children.iter().enumerate() {
                if plan.chosen[g].len() == gate.k {
                    break;
                }
                if sat(c, &ok) {
                    plan.chosen[g].push(((i + 1) as u16, *c));
                    match *c {
                        Child::Gate(h) => stack.push(h),
                        Child::Leaf(l) => plan.leaves.push(l),
                    }
                }
            }
        }
        Some(plan)
    }

    /// Interpolate up the tree. `shares[l]` must hold every planned leaf.
    pub(crate) fn reconstruct(
        &self,
        plan: &Plan,
        shares: &[Option<Word>],
    ) -> Result<Zeroizing<Word>, Error> {
        let mut secrets: Zeroizing<Vec<Word>> = Zeroizing::new(vec![[0; 32]; self.gates.len()]);
        for g in (0..self.gates.len()).rev() {
            if plan.chosen[g].is_empty() {
                continue;
            }
            let points: Zeroizing<Vec<(u16, Word)>> = Zeroizing::new(
                plan.chosen[g]
                    .iter()
                    .map(|&(x, c)| match c {
                        Child::Gate(h) => Ok((x, secrets[h])),
                        Child::Leaf(l) => {
                            shares[l].map(|s| (x, s)).ok_or(Error::InsufficientReleases)
                        }
                    })
                    .collect::<Result<_, _>>()?,
            );
            secrets[g] = *sharing::reconstruct(&points, self.gates[g].k)?;
        }
        Ok(Zeroizing::new(secrets[0]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sharing::{gf2_rank, unit};

    fn eval(f: &Formula, open: &dyn Fn(usize, usize) -> bool) -> bool {
        match f {
            Formula::Member { roster, position } => open(*roster, *position),
            Formula::Threshold { k, children } => {
                children.iter().filter(|c| eval(c, open)).count() >= *k
            }
        }
    }

    fn word(seed: u64) -> Word {
        let mut w = [0; 32];
        pqtr_core::shake256(&[b"test", &seed.to_le_bytes()], &mut w);
        w
    }

    /// For every set of members: the plan exists exactly when the formula
    /// is satisfied, an authorized set reconstructs the key, and for an
    /// unauthorized set the exposed limb-0 bits are a full-rank image of
    /// the coefficient bits that already spans the key's contribution, so
    /// their distribution does not depend on the key.
    fn exhaust(f: &Formula, sizes: &[usize]) {
        let c = Compiled::new(f, sizes).unwrap();
        let members: Vec<(usize, usize)> = sizes
            .iter()
            .enumerate()
            .flat_map(|(r, &n)| (0..n).map(move |p| (r, p)))
            .collect();
        assert!(members.len() <= 12);
        let key = word(0);
        let mut counter = 1;
        let shares = c
            .distribute(&key, &mut |_, m| {
                Zeroizing::new(
                    (0..m)
                        .map(|_| {
                            counter += 1;
                            word(counter)
                        })
                        .collect(),
                )
            })
            .unwrap();
        let widths: Vec<usize> = c.gates.iter().map(|g| g.k - 1).collect();
        let exposed_bits =
            |key: &Word, unit_at: Option<(usize, usize, usize)>, leaves: &[usize]| {
                let s = c
                    .distribute(key, &mut |g, m| {
                        let mut v = vec![[0; 32]; m];
                        if let Some((ug, ui, b)) = unit_at
                            && ug == g
                        {
                            v[ui] = unit(b);
                        }
                        Zeroizing::new(v)
                    })
                    .unwrap();
                leaves.iter().enumerate().fold(0u128, |acc, (row, &l)| {
                    acc | u128::from(u16::from_le_bytes([s[l][0], s[l][1]])) << (16 * row)
                })
            };
        for mask in 0u32..1 << members.len() {
            let open = |r: usize, p: usize| {
                mask >> members.iter().position(|&m| m == (r, p)).unwrap() & 1 == 1
            };
            let have: Vec<bool> = c.leaves.iter().map(|&(r, p)| open(r, p)).collect();
            let authorized = eval(f, &open);
            let plan = c.plan(&have);
            assert_eq!(plan.is_some(), authorized, "mask {mask:b}");
            if let Some(plan) = plan {
                let given: Vec<Option<Word>> = (0..c.leaves.len())
                    .map(|l| plan.leaves.contains(&l).then_some(shares[l]))
                    .collect();
                assert_eq!(*c.reconstruct(&plan, &given).unwrap(), key);
            }
            let leaves: Vec<usize> = (0..c.leaves.len()).filter(|&l| have[l]).collect();
            if leaves.is_empty() || leaves.len() > 8 {
                continue;
            }
            let key_cols: Vec<u128> = (0..16)
                .map(|b| exposed_bits(&unit(b), None, &leaves))
                .collect();
            let mut rand_cols = Vec::new();
            for (g, &w) in widths.iter().enumerate() {
                for i in 0..w {
                    for b in 0..16 {
                        rand_cols.push(exposed_bits(&[0; 32], Some((g, i, b)), &leaves));
                    }
                }
            }
            let both: Vec<u128> = rand_cols.iter().chain(&key_cols).copied().collect();
            let gap = gf2_rank(&both) - gf2_rank(&rand_cols);
            assert_eq!(gap, if authorized { 16 } else { 0 }, "mask {mask:b}");
        }
    }

    #[test]
    fn guardians_and_validators() {
        // 2 of 3 guardians AND 3 of 4 validators.
        exhaust(
            &Formula::all(vec![Formula::roster(0, 2, 3), Formula::roster(1, 3, 4)]),
            &[3, 4],
        );
    }

    #[test]
    fn repeated_members_and_nesting() {
        // (A and B) or (A and C) or 2 of {B, C, D}, over one roster.
        let m = |p| Formula::member(0, p);
        exhaust(
            &Formula::any(vec![
                Formula::all(vec![m(0), m(1)]),
                Formula::all(vec![m(0), m(2)]),
                Formula::threshold(2, vec![m(1), m(2), m(3)]),
            ]),
            &[4],
        );
        exhaust(&m(0), &[1]);
        exhaust(&Formula::roster(0, 3, 5), &[5]);
    }

    #[test]
    fn invalid_formulas() {
        let m = |p| Formula::member(0, p);
        for f in [
            Formula::threshold(0, vec![m(0)]),
            Formula::threshold(2, vec![m(0)]),
            Formula::threshold(1, vec![]),
            m(3),
            Formula::member(1, 0),
        ] {
            assert!(matches!(Compiled::new(&f, &[3]), Err(Error::InvalidAccess)));
        }
        let mut deep = m(0);
        for _ in 0..MAX_DEPTH + 1 {
            deep = Formula::any(vec![deep]);
        }
        assert!(matches!(
            Compiled::new(&deep, &[1]),
            Err(Error::InvalidAccess)
        ));
    }
}
