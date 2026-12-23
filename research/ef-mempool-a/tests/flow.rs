//! The post's lifecycle on committed schedules: tickets in B[n], the
//! committee's votes, `etx_seen` in B[n+1], release, the key part of
//! B[n+2]; then forks, withholding, the circuit breaker and evidence.
use ef_mempool_a::chain::*;
use ef_mempool_a::slot::*;
use pqtr_core::{
    Hash, sha3_256,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::{Cell, Error, ExcludedTicket, OneTimeKey, PublishedTicketKey, TicketRelease};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const BITS: u8 = 2;
const M: u32 = 7;
const T: usize = 5;
const PTC: usize = 10;

struct User {
    n: u8,
    ticket: TicketTx,
    tx: Vec<u8>,
}

impl User {
    /// The ticket's one-time spending key. Signing consumes it; a test
    /// signs once per user.
    fn key(&self) -> OneTimeKey {
        OneTimeKey::from_seed(Zeroizing::new([self.n; 32]))
    }
}

fn user(n: u8) -> User {
    let tx = format!("transfer {n}").into_bytes();
    let mut u = User {
        n,
        ticket: TicketTx {
            commitment: sha3_256(&[b"commitment", &tx, &[n]]),
            holder: [0; 32],
            nonce: u64::from(n),
        },
        tx,
    };
    u.ticket.holder = u.key().holder();
    u
}

/// An encrypted transaction as its sender broadcast it.
#[derive(Clone)]
struct Sent {
    block: Hash,
    index: u32,
    cell: Cell,
}

struct World {
    chain: Chain,
    members: Vec<Member>,
    committee: Committee,
    proposer: (VerifyKey, SigningKey),
    /// The encrypted transactions that were broadcast, by the block they
    /// name and their ticket index.
    cells: BTreeMap<Hash, BTreeMap<u32, Cell>>,
}

fn world() -> World {
    let members: Vec<Member> = (0..M)
        .map(|id| Member::new(id, 8..15, BITS).unwrap())
        .collect();
    let committee = Committee::of(&members, BITS, T);
    World {
        chain: Chain::new(),
        members,
        committee,
        proposer: sig::keygen(&[200; 32]),
        cells: BTreeMap::new(),
    }
}

impl World {
    fn block(&mut self, slot: u64, parent: Hash, tickets: &[&User]) -> (Hash, SignedHeader) {
        self.raw(slot, parent, tickets, None, KeyPart::None)
    }

    fn raw(
        &mut self,
        slot: u64,
        parent: Hash,
        tickets: &[&User],
        seen: Option<Seen>,
        key: KeyPart,
    ) -> (Hash, SignedHeader) {
        let block = Block {
            slot,
            parent,
            proposer: 9,
            tickets: tickets.iter().map(|u| u.ticket.clone()).collect(),
            seen,
            key,
        };
        let header = SignedHeader::sign(&block, &self.proposer.1);
        (self.chain.add(block).unwrap(), header)
    }

    /// B[n+1] for `block` with the given bitfield.
    fn child(&mut self, slot: u64, block: Hash, bits: &[bool]) -> Hash {
        let seen = Seen {
            block,
            bits: bits.to_vec(),
        };
        self.raw(slot, block, &[], Some(seen), KeyPart::None).0
    }

    fn keys(&self, slot: u64, index: u32) -> Result<Vec<PublishedTicketKey>, Error> {
        self.members.iter().map(|m| m.key(slot, index)).collect()
    }

    /// A sender's part after it has seen its ticket in `block`. The cell
    /// is broadcast: every member holds it from now on.
    fn seal(&mut self, u: &User, block: Hash, index: u32) -> Sent {
        let slot = self.chain.get(&block).unwrap().slot;
        let access = self
            .committee
            .access(&block, slot, index, &self.keys(slot, index).unwrap())
            .unwrap();
        let ct = access
            .encrypt(&context(&block, index, &u.ticket.id()), &u.tx)
            .unwrap();
        let held = reservation(slot, BITS, index, u.ticket.holder).unwrap();
        let cell = Cell::new(held, u.key(), ct).unwrap();
        self.cells
            .entry(block)
            .or_default()
            .insert(index, cell.clone());
        Sent { block, index, cell }
    }

    /// Open one ticket's ciphertext with whatever releases are at hand.
    fn open(&self, u: &User, etx: &Sent, releases: &[TicketRelease]) -> Result<Vec<u8>, Error> {
        let slot = self.chain.get(&etx.block).unwrap().slot;
        self.committee
            .access(&etx.block, slot, etx.index, &self.keys(slot, etx.index)?)?
            .decrypt(
                &context(&etx.block, etx.index, &u.ticket.id()),
                &etx.cell.ciphertext,
                releases,
            )
    }

    /// Every member decides about `block` with the same view.
    fn act(
        &mut self,
        who: std::ops::Range<usize>,
        head: Hash,
        confirmed: &[Hash],
        votes: &[Vec<bool>],
        block: Hash,
    ) -> (Vec<TicketRelease>, Vec<Refusal>) {
        let confirmed: BTreeSet<Hash> = confirmed.iter().copied().collect();
        let none = BTreeMap::new();
        let cells = self.cells.get(&block).unwrap_or(&none);
        let (mut releases, mut refusals) = (Vec::new(), Vec::new());
        for m in &mut self.members[who] {
            let view = View {
                chain: &self.chain,
                head,
                confirmed: &confirmed,
                ptc_size: PTC,
                votes,
                cells,
            };
            match m.act(&view, block).unwrap() {
                Action::Release(r) => releases.push(r),
                Action::Refuse(r) => refusals.push(r),
                Action::Wait | Action::Empty => {}
            }
        }
        (releases, refusals)
    }
}

/// The votes of the timeliness committee for `block`: voter v votes "seen"
/// for a ticket if a cell that is valid for it under this block reached
/// it. `reach[j]` is the number of voters the j-th cell reached.
fn votes(chain: &Chain, block: Hash, etxs: &[&Sent], reach: &[usize]) -> Vec<Vec<bool>> {
    let tickets = chain.get(&block).unwrap().tickets.len();
    (0..PTC)
        .map(|v| {
            (0..tickets)
                .map(|j| {
                    etxs.iter().zip(reach).any(|(e, &r)| {
                        e.index as usize == j && admits(chain, BITS, block, &e.cell) && v < r
                    })
                })
                .collect()
        })
        .collect()
}

fn by_index(etxs: &[&Sent]) -> BTreeMap<u32, Cell> {
    etxs.iter().map(|e| (e.index, e.cell.clone())).collect()
}

#[test]
fn three_blocks_open_the_seen_tickets_in_ticket_order() {
    let mut w = world();
    let (a, b, c) = (user(1), user(2), user(3));
    let g = w.chain.genesis;
    let (b10, _) = w.block(10, g, &[&a, &b, &c]);
    let etxs = [w.seal(&a, b10, 0), w.seal(&b, b10, 1), w.seal(&c, b10, 2)];
    let refs: Vec<&Sent> = etxs.iter().collect();
    let v = votes(&w.chain, b10, &refs, &[PTC, PTC, PTC]);
    assert_eq!(bounds(PTC, 3, &v), vec![Bound::Must; 3]);
    let b11 = w.child(11, b10, &[true, true, true]);

    // Before a member holds B[n+1] as confirmed it refuses, and keeps its
    // lane: a refusal is "not now".
    let (none, refusals) = w.act(0..7, b11, &[], &v, b10);
    assert!(none.is_empty());
    assert_eq!(refusals.len(), 7);
    assert!(refusals.iter().all(|r| r.reason == Reason::NotConfirmed));
    assert!(
        refusals
            .iter()
            .zip(&w.committee.records)
            .all(|(r, (_, k))| r.verify(k))
    );

    let (releases, refusals) = w.act(0..7, b11, &[b11], &v, b10);
    assert!(refusals.is_empty());
    assert_eq!(releases.len(), 7);
    let seen = w.chain.get(&b11).unwrap().seen.clone().unwrap();
    assert_eq!(w.committee.releasers(&b10, 10, &seen, &releases).len(), 7);

    // The key part of B[n+2], from any t releases.
    let keys = |j| w.keys(10, j);
    let part = w
        .committee
        .key_part(
            &w.chain,
            b10,
            &seen,
            &by_index(&refs),
            &keys,
            &releases[2..],
        )
        .unwrap();
    assert_eq!(
        part,
        KeyPart::Opened {
            block: b10,
            transactions: vec![
                (0, Some(a.tx.clone())),
                (1, Some(b.tx.clone())),
                (2, Some(c.tx.clone()))
            ],
        }
    );
    assert_eq!(
        w.committee
            .key_part(
                &w.chain,
                b10,
                &seen,
                &by_index(&refs),
                &keys,
                &releases[3..]
            )
            .err(),
        Some(Error::InsufficientReleases)
    );
    let (b12, _) = w.raw(12, b11, &[], None, part);
    assert_eq!(w.chain.history(b12, 10, 12), vec![SlotState::Good; 3]);

    // Each member acted once. Its lane is gone.
    for m in &w.members {
        assert_eq!(
            m.stolen()
                .ticket_release(m.schedule(), lane(10), &[0])
                .err(),
            Some(Error::Punctured)
        );
        assert_eq!(m.leak(11, &[0]).map(|r| r.member), Ok(m.id));
    }
}

#[test]
fn a_ticket_that_was_not_seen_stays_sealed() {
    let mut w = world();
    let (a, b, c) = (user(1), user(2), user(3));
    let g = w.chain.genesis;
    let (b10, _) = w.block(10, g, &[&a, &b, &c]);
    let etxs = [w.seal(&a, b10, 0), w.seal(&b, b10, 1), w.seal(&c, b10, 2)];
    let refs: Vec<&Sent> = etxs.iter().collect();
    // b's reached 3 of 10 voters, c's reached 6.
    let v = votes(&w.chain, b10, &refs, &[PTC, 3, 6]);
    assert_eq!(
        bounds(PTC, 3, &v),
        vec![Bound::Must, Bound::MustNot, Bound::May]
    );

    // A proposer that sets b's bit: no member releases for its block, and
    // no member erases anything for it.
    let bad = w.child(11, b10, &[true, true, true]);
    let (none, refusals) = w.act(0..7, bad, &[bad], &v, b10);
    assert!(none.is_empty());
    assert!(refusals.iter().all(|r| r.reason == Reason::BadSeen));
    assert!(w.committee.refused(&b10, &refusals));

    let b11 = w.child(12, b10, &[true, false, true]);
    let (releases, _) = w.act(0..7, b11, &[b11], &v, b10);
    assert_eq!(releases.len(), 7);
    assert_eq!(w.open(&a, &etxs[0], &releases), Ok(a.tx.clone()));
    assert_eq!(w.open(&c, &etxs[2], &releases), Ok(c.tx.clone()));
    // b's ciphertext was broadcast and is public. All seven releases do
    // not open it, and nothing a member still holds derives its key.
    assert_eq!(w.open(&b, &etxs[1], &releases), Err(Error::NotIncluded));
    for m in &w.members {
        for set in [&[1u32][..], &[0, 1, 2, 3]] {
            assert_eq!(
                m.stolen().ticket_release(m.schedule(), lane(10), set).err(),
                Some(Error::Punctured)
            );
        }
    }
    let seen = w.chain.get(&b11).unwrap().seen.clone().unwrap();
    let keys = |j| w.keys(10, j);
    let part = w
        .committee
        .key_part(&w.chain, b10, &seen, &by_index(&refs), &keys, &releases)
        .unwrap();
    assert_eq!(
        part,
        KeyPart::Opened {
            block: b10,
            transactions: vec![(0, Some(a.tx.clone())), (2, Some(c.tx.clone()))],
        }
    );
}

#[test]
fn withholding_is_tolerated_up_to_m_minus_t() {
    let mut w = world();
    let (a, b) = (user(1), user(2));
    let g = w.chain.genesis;
    let (b10, _) = w.block(10, g, &[&a, &b]);
    let etxs = [w.seal(&a, b10, 0), w.seal(&b, b10, 1)];
    let refs: Vec<&Sent> = etxs.iter().collect();
    let v = votes(&w.chain, b10, &refs, &[PTC, PTC]);
    let b11 = w.child(11, b10, &[true, true]);
    let seen = w.chain.get(&b11).unwrap().seen.clone().unwrap();

    // Members 0..4 release. Members 4..7 do not hold B[n+1] as confirmed.
    let (four, _) = w.act(0..4, b11, &[b11], &v, b10);
    let (none, refusals) = w.act(4..7, b11, &[], &v, b10);
    assert!(none.is_empty());
    assert_eq!(
        w.open(&a, &etxs[0], &four),
        Err(Error::InsufficientReleases)
    );
    // Three refusals are more than m - t: the next block may go without a
    // key. Two are not.
    assert!(w.committee.refused(&b10, &refusals));
    assert!(!w.committee.refused(&b10, &refusals[..2]));
    let (b12, _) = w.raw(12, b11, &[], None, KeyPart::Refused { block: b10 });
    assert_eq!(
        w.chain.history(b12, 11, 12),
        vec![SlotState::Good, SlotState::Refused]
    );

    // One of the three comes round: t releases, with two members silent
    // for good.
    let (fifth, _) = w.act(4..5, b12, &[b11], &v, b10);
    let releases = [four, fifth].concat();
    assert_eq!(releases.len(), T);
    let keys = |j| w.keys(10, j);
    let part = w
        .committee
        .key_part(&w.chain, b10, &seen, &by_index(&refs), &keys, &releases)
        .unwrap();
    assert_eq!(
        part,
        KeyPart::Opened {
            block: b10,
            transactions: vec![(0, Some(a.tx.clone())), (1, Some(b.tx.clone()))],
        }
    );
    // A release that is not the cover of the bitfield does not count.
    let short = w.members[5].leak(10, &[0]).unwrap();
    let mut padded = releases[..4].to_vec();
    padded.push(short);
    assert_eq!(w.committee.releasers(&b10, 10, &seen, &padded).len(), 4);
    assert_eq!(
        w.committee
            .key_part(&w.chain, b10, &seen, &by_index(&refs), &keys, &padded)
            .err(),
        Some(Error::InsufficientReleases)
    );
}

#[test]
fn a_ticket_whose_block_is_reorged_to_another_slot_stays_sealed() {
    let mut w = world();
    let (victim, other) = (user(1), user(2));
    let g = w.chain.genesis;
    // Fork 1: the victim's ticket in the block of slot 10.
    let (b10, _) = w.block(10, g, &[&victim]);
    let etx = w.seal(&victim, b10, 0);
    // Copies of every member's state while fork 1 is still alive.
    let early: Vec<_> = w.members.iter().map(|m| m.stolen()).collect();

    // Fork 2 wins: slot 10 is empty, another ticket sits at index 0 of the
    // block of slot 11, and its encrypted transaction is seen.
    let (c11, _) = w.block(11, g, &[&other]);
    let etx2 = w.seal(&other, c11, 0);
    let v = votes(&w.chain, c11, &[&etx2], &[PTC]);
    let c12 = w.child(12, c11, &[true]);

    // The victim's cell is none for the other block: it names the lane of
    // slot 10.
    assert!(admits(&w.chain, BITS, b10, &etx.cell));
    assert!(!admits(&w.chain, BITS, c11, &etx.cell));
    assert_eq!(votes(&w.chain, c11, &[&etx], &[PTC])[0], vec![false]);

    // Asked about the block that lost, a member on fork 2 refuses.
    let (none, refusals) = w.act(0..7, c12, &[c12], &v, b10);
    assert!(none.is_empty());
    assert_eq!(refusals.len(), 7);
    assert!(refusals.iter().all(|r| r.reason == Reason::NotCanonical));

    let (releases, _) = w.act(0..7, c12, &[c12], &v, c11);
    assert_eq!(releases.len(), 7);
    assert_eq!(w.open(&other, &etx2, &releases), Ok(other.tx.clone()));
    // Same index, other slot: the releases are for another lane.
    assert!(w.open(&victim, &etx, &releases).is_err());

    // Until the members erase, the claim rests on their silence: t states
    // copied before finality open the victim's ticket.
    let leaked: Vec<TicketRelease> = early
        .iter()
        .zip(&w.members)
        .take(T)
        .map(|(s, m)| s.ticket_release(m.schedule(), lane(10), &[0]).unwrap())
        .collect();
    assert_eq!(w.open(&victim, &etx, &leaked), Ok(victim.tx.clone()));
    assert_eq!(
        w.open(&victim, &etx, &leaked[1..]),
        Err(Error::InsufficientReleases)
    );

    // Fork 2 is finalized. Every member erases the lane of the empty slot.
    for m in &mut w.members {
        m.finalize(&w.chain, c12);
    }
    for m in &w.members {
        assert_eq!(
            m.stolen()
                .ticket_release(m.schedule(), lane(10), &[0])
                .err(),
            Some(Error::Punctured)
        );
        // Later lanes are untouched.
        assert!(m.leak(13, &[0]).is_ok());
    }
}

#[test]
fn a_cell_counts_only_for_the_block_its_context_names() {
    let mut w = world();
    let (victim, attacker) = (user(1), user(66));
    let g = w.chain.genesis;
    let (b10, _) = w.block(10, g, &[&victim]);
    // A second block of the slot, with the same ticket at the same index.
    let (y10, _) = w.block(10, g, &[&victim, &attacker]);
    let etx = w.seal(&victim, b10, 0);
    // The cell itself is good for the second block: it verifies, and its
    // reservation is the one that block gives the victim at index 0.
    assert_eq!(etx.cell.verify(), Ok(()));
    assert_eq!(
        Ok(etx.cell.reservation),
        reservation(10, BITS, 0, w.chain.get(&y10).unwrap().tickets[0].holder)
    );
    // The context is what refuses it.
    assert!(admits(&w.chain, BITS, b10, &etx.cell));
    assert!(!admits(&w.chain, BITS, y10, &etx.cell));
    // A cell under the victim's context that another ticket's key signed
    // is none for the victim's ticket.
    let ct = w
        .committee
        .access(&b10, 10, 0, &w.keys(10, 0).unwrap())
        .unwrap()
        .encrypt(&context(&b10, 0, &victim.ticket.id()), b"x")
        .unwrap();
    let held = reservation(10, BITS, 0, attacker.ticket.holder).unwrap();
    let forged = Cell::new(held, attacker.key(), ct).unwrap();
    assert_eq!(forged.verify(), Ok(()));
    assert!(!admits(&w.chain, BITS, b10, &forged));
}

#[test]
fn a_member_releases_only_with_a_valid_cell_for_every_seen_ticket() {
    let mut w = world();
    let (a, b) = (user(1), user(2));
    let g = w.chain.genesis;
    let (b10, _) = w.block(10, g, &[&a, &b]);
    let (ea, eb) = (w.seal(&a, b10, 0), w.seal(&b, b10, 1));
    let all = vec![vec![true, true]; PTC];

    // Another block of the slot lists a's ticket at the same index, and
    // its child sets the bit. The only cell for that ticket is the one a
    // sealed for the first block: under this block it is no cell, whatever
    // the votes say. No member releases, and none erases.
    let (y10, _) = w.block(10, g, &[&a]);
    w.cells.insert(y10, [(0, ea.cell.clone())].into());
    let y11 = w.child(11, y10, &[true]);
    let (none, refusals) = w.act(0..7, y11, &[y11], &all[..], y10);
    assert!(none.is_empty());
    assert_eq!(refusals.len(), 7);
    assert!(refusals.iter().all(|r| r.reason == Reason::NoCell));

    // On the first block's chain both bits are set. A member that never
    // received b's cell refuses and keeps its lane.
    let b11 = w.child(11, b10, &[true, true]);
    w.cells.get_mut(&b10).unwrap().remove(&1);
    let (none, refusals) = w.act(0..3, b11, &[b11], &all, b10);
    assert!(none.is_empty());
    assert!(refusals.iter().all(|r| r.reason == Reason::NoCell));
    assert!(w.committee.refused(&b10, &refusals));
    // The cell arrives: all seven release, the three included.
    w.cells.get_mut(&b10).unwrap().insert(1, eb.cell.clone());
    let (releases, _) = w.act(0..7, b11, &[b11], &all, b10);
    assert_eq!(releases.len(), 7);
    assert_eq!(w.open(&a, &ea, &releases), Ok(a.tx.clone()));
    assert_eq!(w.open(&b, &eb, &releases), Ok(b.tx.clone()));
}

/// One proposer signs two blocks for slot 10. The victim's ticket is at
/// index 0 of the first, the attacker's own ticket at index 0 of the
/// second, and the second wins. `informed` members hold both headers.
fn twins(refuse: bool, informed: usize) -> (World, User, Sent, Vec<TicketRelease>, Vec<Refusal>) {
    let mut w = world();
    let (victim, attacker) = (user(1), user(66));
    let g = w.chain.genesis;
    let (b10, h1) = w.block(10, g, &[&victim]);
    let (x10, h2) = w.block(10, g, &[&attacker]);
    let etx = w.seal(&victim, b10, 0);
    let etx2 = w.seal(&attacker, x10, 0);
    let proposer = w.proposer.0.clone();
    for (i, m) in w.members.iter_mut().enumerate() {
        m.refuse_twins = refuse;
        m.observe(&h2, &proposer);
        if i < informed {
            // The victim's encrypted transaction travels with the signed
            // header of the block it names.
            m.observe(&h1, &proposer);
        }
    }
    let v = votes(&w.chain, x10, &[&etx2], &[PTC]);
    let x11 = w.child(11, x10, &[true]);
    let (releases, refusals) = w.act(0..7, x11, &[x11], &v, x10);
    (w, victim, etx, releases, refusals)
}

#[test]
fn two_blocks_in_one_slot_share_their_keys() {
    // Without the rule, the block that wins opens the ticket of the block
    // that lost, though every member knew of both.
    let (w, victim, etx, releases, _) = twins(false, 7);
    assert_eq!(releases.len(), 7);
    assert_eq!(w.open(&victim, &etx, &releases), Ok(victim.tx.clone()));
}

#[test]
fn members_that_hold_both_blocks_of_a_slot_refuse_it_for_good() {
    // m - t + 1 = 3 members hold both headers.
    let (w, victim, etx, releases, refusals) = twins(true, 3);
    assert_eq!(releases.len(), 4);
    assert_eq!(refusals.len(), 3);
    assert!(refusals.iter().all(|r| r.reason == Reason::Equivocation));
    assert_eq!(
        w.open(&victim, &etx, &releases),
        Err(Error::InsufficientReleases)
    );
    // The three have erased the lane: no fifth release can follow.
    for m in &w.members[..3] {
        assert_eq!(m.leak(10, &[0]).err(), Some(Error::Punctured));
        let proof = m.equivocation(10).unwrap();
        assert!(proof.verify(&w.proposer.0));
    }
    // The slot's own tickets are lost with it.
    let x10 = refusals[0].block;
    assert!(w.committee.refused(&x10, &refusals));

    // The limit: with only m - t members informed, t still release.
    let (w, victim, etx, releases, _) = twins(true, 2);
    assert_eq!(releases.len(), 5);
    assert_eq!(w.open(&victim, &etx, &releases), Ok(victim.tx.clone()));
}

#[test]
fn a_release_for_a_ticket_that_was_not_included_names_its_member() {
    let mut w = world();
    let (a, b, c) = (user(1), user(2), user(3));
    let g = w.chain.genesis;
    let (b10, _) = w.block(10, g, &[&a, &b, &c]);
    let etxs = [w.seal(&a, b10, 0), w.seal(&b, b10, 1), w.seal(&c, b10, 2)];
    let refs: Vec<&Sent> = etxs.iter().collect();
    let v = votes(&w.chain, b10, &refs, &[PTC, 3, PTC]);
    let b11 = w.child(11, b10, &[true, false, true]);
    let included = [0u32, 2];

    // Member 3 is corrupt: its cover reaches b's ticket.
    let wide = w.members[3].leak(10, &[0, 1, 2]).unwrap();
    let (releases, _) = w.act(0..7, b11, &[b11], &v, b10);
    let c3 = w.committee.records[3].0;
    let evidence = ExcludedTicket(wide.opening(1).unwrap());
    assert_eq!(evidence.verify(&c3, lane(10), &included), Ok(()));
    assert_eq!(evidence.0.member, 3);
    // It names nobody else.
    for (i, (c, _)) in w.committee.records.iter().enumerate() {
        if i != 3 {
            assert!(evidence.verify(c, lane(10), &included).is_err());
        }
    }
    // An honest release gives no such evidence.
    for r in &releases {
        assert_eq!(r.opening(1).err(), Some(Error::NotIncluded));
        let c = w.committee.records[r.member as usize].0;
        assert_eq!(
            ExcludedTicket(r.opening(0).unwrap()).verify(&c, lane(10), &included),
            Err(Error::NotExcluded)
        );
    }
    // With four corrupt members short of t, b stays sealed; the corrupt
    // release is one of the t that would open it.
    assert_eq!(
        w.open(&b, &etxs[1], &[wide]),
        Err(Error::InsufficientReleases)
    );
}

#[test]
fn the_evidence_is_only_as_final_as_the_confirmation() {
    // An honest member releases for a block it holds as confirmed. Then
    // another fork is finalized in which slot 10 is empty. The same
    // evidence now verifies against the honest member.
    let mut w = world();
    let (a, other) = (user(1), user(2));
    let g = w.chain.genesis;
    let (b10, _) = w.block(10, g, &[&a]);
    let etx = w.seal(&a, b10, 0);
    let v = votes(&w.chain, b10, &[&etx], &[PTC]);
    let b11 = w.child(11, b10, &[true]);
    let (releases, _) = w.act(0..1, b11, &[b11], &v, b10);
    let (c12, _) = w.block(12, g, &[&other]);
    assert!(!w.chain.contains(c12, b10));
    let finalized_list: [u32; 0] = [];
    let c0 = w.committee.records[0].0;
    assert_eq!(
        ExcludedTicket(releases[0].opening(0).unwrap()).verify(&c0, lane(10), &finalized_list),
        Ok(())
    );
}

#[test]
fn the_circuit_breaker_voids_pending_tickets() {
    let mut w = world();
    let a = user(1);
    let g = w.chain.genesis;
    let (b9, _) = w.block(9, g, &[]);
    let (b10, _) = w.block(10, b9, &[&a]);
    let etx = w.seal(&a, b10, 0);
    let v = votes(&w.chain, b10, &[&etx], &[PTC]);
    let b11 = w.child(11, b10, &[true]);
    // The committee is silent. Slot 12 is refused, 13 missed, 14 refused.
    let (b12, _) = w.raw(12, b11, &[], None, KeyPart::Refused { block: b10 });
    let (b14, _) = w.raw(14, b12, &[], None, KeyPart::Refused { block: b10 });
    let history = w.chain.history(b14, 9, 14);
    assert_eq!(
        history,
        vec![
            SlotState::Good,
            SlotState::Good,
            SlotState::Good,
            SlotState::Refused,
            SlotState::Missed,
            SlotState::Refused
        ]
    );
    let breaker = Breaker {
        window: 6,
        pause_at: 2,
        void_at: 3,
    };
    assert!(breaker.tickets_allowed(&history[..4]));
    assert!(!breaker.tickets_allowed(&history[..5]));
    assert!(!breaker.void_pending(&history[..5]));
    assert!(breaker.void_pending(&history));
    // Void: every member erases the lane. The ticket is not executed and
    // not opened, whoever comes back later.
    for m in &mut w.members {
        m.void(10);
    }
    let confirmed: BTreeSet<Hash> = [b11].into();
    for m in &mut w.members {
        let view = View {
            chain: &w.chain,
            head: b14,
            confirmed: &confirmed,
            ptc_size: PTC,
            votes: &v,
            cells: &w.cells[&b10],
        };
        assert_eq!(m.act(&view, b10).err(), Some(Error::Punctured));
    }
}

#[test]
fn a_rejected_payload_voids_its_tickets() {
    let mut w = world();
    let a = user(1);
    let g = w.chain.genesis;
    let (b10, _) = w.block(10, g, &[&a]);
    let etx = w.seal(&a, b10, 0);
    let v = votes(&w.chain, b10, &[&etx], &[PTC]);
    w.chain.rejected.insert(b10);
    let b11 = w.child(11, b10, &[true]);
    assert_eq!(
        w.chain.history(b11, 10, 11),
        vec![SlotState::Rejected, SlotState::Good]
    );
    let (releases, refusals) = w.act(0..7, b11, &[b11], &v, b10);
    assert!(releases.is_empty() && refusals.is_empty());
    for m in &w.members {
        assert_eq!(m.leak(10, &[0]).err(), Some(Error::Punctured));
    }
}
