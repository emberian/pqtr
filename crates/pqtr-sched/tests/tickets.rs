//! Ticketed lanes end to end: reservation, sealing to ticket keys, release
//! of the minimal cover, opening, erasure and evidence.
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    keccak,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::*;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const CHAIN: u64 = 42;
const EPOCH: u64 = 7;
const BITS: u8 = 4;
const N: u32 = 4;
const T: usize = 3;

fn tag(lane: u64, outcome: u32) -> Tag {
    Tag::round(Slot {
        chain_id: CHAIN,
        epoch: EPOCH,
        round: lane,
        outcome,
    })
}

struct Operator {
    master: Master,
    epoch: Epoch,
}

impl Operator {
    /// What a thief finds: a copy of the whole secret state.
    fn stolen(&self) -> Master {
        Master::import(&self.master.export()).unwrap()
    }
}

fn operators(n: u32, plain: &[Tag], ticketed: &[(Tag, u8)]) -> Vec<Operator> {
    (0..n)
        .map(|id| {
            let master = Master::generate().unwrap();
            let epoch = master.commit_ticketed(id, plain, ticketed).unwrap();
            Operator { master, epoch }
        })
        .collect()
}

fn keys(ops: &[Operator], ticket: Ticket) -> Vec<(Commitment, PublishedTicketKey)> {
    ops.iter()
        .map(|o| {
            (
                o.epoch.commitment(),
                o.epoch.publish_ticket(ticket).unwrap(),
            )
        })
        .collect()
}

fn access(ops: &[Operator], ticket: Ticket) -> Access {
    Access::ticket_threshold(ticket, T, &keys(ops, ticket)).unwrap()
}

/// A sender with one admission key per cell it signs: the key restored
/// from its seed each time. Signing twice under one key gives the key up,
/// which only the tests that do it on purpose do.
struct Sender {
    seed: [u8; 32],
    holder: [u8; 32],
}

impl Sender {
    fn new(seed: u8) -> Self {
        let holder = OneTimeKey::from_seed(Zeroizing::new([seed; 32])).holder();
        Self {
            seed: [seed; 32],
            holder,
        }
    }
    fn holder(&self) -> [u8; 32] {
        self.holder
    }
    fn key(&self) -> OneTimeKey {
        OneTimeKey::from_seed(Zeroizing::new(self.seed))
    }
    /// Seal a payload to the reserved ticket and sign it into a cell.
    fn cell(&self, ops: &[Operator], r: Reservation, payload: &[u8]) -> Cell {
        let ct = access(ops, r.ticket).encrypt(b"ctx", payload).unwrap();
        self.sign(r, ct)
    }
    fn sign(&self, r: Reservation, ciphertext: Vec<u8>) -> Cell {
        Cell::new(r, self.key(), ciphertext).unwrap()
    }
}

const FREEZE: u64 = 1_000;
const M: u8 = 4;
const QUORUM: usize = 3;

/// Evidence that names its outcome in its first byte.
struct Named;
impl Evidence for Named {
    fn kind(&self) -> Kind {
        Kind::OwnChain
    }
    fn outcome(&self, _: &[u8], _: Tag, evidence: &[u8]) -> Option<u32> {
        evidence.first().map(|&b| u32::from(b))
    }
}

/// The chain's ledger: payments that can be charged once each.
#[derive(Default)]
struct Funds {
    unspent: BTreeSet<[u8; 32]>,
    minted: u64,
}

impl Funds {
    fn pay(&mut self) -> [u8; 32] {
        self.minted += 1;
        let r = keccak(&[b"payment", &self.minted.to_le_bytes()]);
        self.unspent.insert(r);
        r
    }
}

impl Funding for Funds {
    fn charge(&mut self, _: &Reservation, reference: &[u8; 32]) -> Result<(), Error> {
        if self.unspent.remove(reference) {
            Ok(())
        } else {
            Err(Error::Unfunded)
        }
    }
}

fn acknowledger_key(i: u8) -> (VerifyKey, SigningKey) {
    sig::keygen(&[200 + i; 32])
}

fn admission(freeze: u64) -> Admission {
    let keys = (0..M).map(|i| acknowledger_key(i).0).collect();
    Admission::new(keys, QUORUM, freeze).unwrap()
}

fn grant(reservation: Reservation, funding: [u8; 32]) -> Grant {
    Grant {
        reservation,
        funding,
    }
}

/// A quorum's signatures without an honest acknowledger's checks.
fn signed(signers: std::ops::Range<u8>, grants: &[Grant], height: u64) -> Vec<Ack> {
    signers
        .map(|i| Ack::sign(u16::from(i), &acknowledger_key(i).1, grants, height).unwrap())
        .collect()
}

/// One validator's view of the home chain: ticketed own-chain lanes with
/// three outcomes (the last is failure), M acknowledgers at threshold
/// QUORUM, and a ledger. Every call that changes state is one block.
struct Chain {
    resolver: Resolver,
    policy: Admission,
    acks: Vec<Acknowledger>,
    funds: Funds,
    height: u64,
}

impl Chain {
    fn new(lanes: &[u64]) -> Self {
        Self::with_freeze(lanes, FREEZE)
    }

    fn with_freeze(lanes: &[u64], freeze: u64) -> Self {
        let policy = admission(freeze);
        let mut resolver = Resolver::new(CHAIN, EPOCH);
        for &l in lanes {
            let res = Resolution {
                kind: Kind::OwnChain,
                outcomes: 3,
                deadline: 1 << 20,
                verifier: vec![],
            };
            resolver
                .found_ticketed(l, res, BITS, policy.clone())
                .unwrap();
        }
        let acks = (0..M)
            .map(|i| Acknowledger::new(u16::from(i), acknowledger_key(i).1))
            .collect();
        Self {
            resolver,
            policy,
            acks,
            funds: Funds::default(),
            height: 0,
        }
    }

    fn block(&mut self) -> u64 {
        self.height += 1;
        self.height
    }

    /// Acknowledgments of the first QUORUM acknowledgers at the current
    /// height.
    fn receipt(&mut self, grants: &[Grant]) -> Receipt {
        let height = self.height;
        let acks = self.acks[..QUORUM]
            .iter_mut()
            .map(|a| a.ack(&self.policy, grants, height).unwrap())
            .collect();
        Receipt::new(grants.to_vec(), height, acks)
    }

    /// Request the lowest free ticket of `t` for `holder` with a fresh
    /// payment in one block, and record its quorum receipt in the next.
    fn reserve_receipt(&mut self, t: Tag, holder: [u8; 32]) -> Receipt {
        let ticket = self.resolver.next_free(t).unwrap();
        let r = Reservation { ticket, holder };
        let funding = self.funds.pay();
        let h = self.block();
        self.resolver
            .request(h, &r, &funding, &mut self.funds)
            .unwrap();
        assert_eq!(self.resolver.holder(ticket), Some(holder));
        let receipt = self.receipt(&[grant(r, funding)]);
        let h = self.block();
        self.resolver.acknowledge(h, &receipt).unwrap();
        receipt
    }

    fn reserve(&mut self, t: Tag, holder: [u8; 32]) -> Reservation {
        self.reserve_receipt(t, holder).grants[0].reservation
    }

    fn admit(&mut self, cell: &Cell) -> Result<u32, Error> {
        let h = self.block();
        self.resolver.admit_cell(h, cell)
    }

    /// Admit `t`'s outcome in the next block, then commit that block.
    fn decide(&mut self, t: Tag) -> Decision {
        let h = self.block();
        let outcome = [t.outcome() as u8];
        self.resolver
            .submit(t.kind, t.lane(), h, &outcome, &Named)
            .unwrap();
        assert_eq!(
            self.resolver.decision(t.kind, t.lane()),
            Err(Error::NotDecided)
        );
        self.resolver.commit(h).unwrap();
        self.resolver.decision(t.kind, t.lane()).unwrap()
    }
}

/// Every operator releases against the decision and erases the lane.
fn resolve(ops: &mut [Operator], d: &Decision) -> Vec<TicketRelease> {
    ops.iter_mut()
        .map(|o| o.master.resolve_tickets(&o.epoch, d).unwrap().unwrap())
        .collect()
}

/// A decided lane whose block lists exactly `included` of `t`'s tickets:
/// every ticket up to the largest is reserved, only the listed ones get a
/// cell.
fn decided_with(ops: &[Operator], t: Tag, included: &[u32]) -> (Chain, Decision) {
    let mut chain = Chain::new(&[t.lane()]);
    let max = included.iter().copied().max().unwrap_or(0);
    for j in 0..=max {
        let s = Sender::new(100 + j as u8);
        let r = chain.reserve(t, s.holder());
        if included.contains(&j) {
            let one = Access::ticket_threshold(r.ticket, 1, &keys(ops, r.ticket)).unwrap();
            let ct = one.encrypt(b"ctx", b"x").unwrap();
            chain.admit(&s.sign(r, ct)).unwrap();
        }
    }
    let d = chain.decide(t);
    assert_eq!(d.included(), Some(included));
    (chain, d)
}

/// Reserve, seal, admit, finalize, release, open. Three orders, one left
/// out of the block.
#[test]
fn ticketed_lane_end_to_end() {
    let lane = tag(30, 0);
    let mut ops = operators(N, &[tag(31, 0)], &[(lane, BITS)]);
    assert_eq!(ops[0].epoch.ticket_bits(lane), Some(BITS));
    assert_eq!(ops[0].epoch.ticket_bits(tag(31, 0)), None);
    // A ticketed tag has no key or seed of its own.
    assert_eq!(ops[0].epoch.publish(lane).err(), Some(Error::WrongSlot));
    assert_eq!(
        ops[0].master.release(&ops[0].epoch, lane).err(),
        Some(Error::WrongSlot)
    );
    let mut chain = Chain::new(&[30, 31]);
    let senders: Vec<Sender> = (1..=3).map(Sender::new).collect();
    let cells: Vec<Cell> = senders
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let r = chain.reserve(lane, s.holder());
            assert_eq!(r.ticket.index, i as u32);
            s.cell(&ops, r, format!("order {i}").as_bytes())
        })
        .collect();
    for c in &cells {
        assert_eq!(
            sealed_to(&c.ciphertext).unwrap(),
            vec![RosterName::Ticket(c.reservation.ticket)]
        );
        assert_eq!(Cell::decode(&c.encode()).unwrap(), *c);
    }
    // The block takes the first and the third.
    assert_eq!(chain.admit(&cells[0]), Ok(0));
    assert_eq!(chain.admit(&cells[2]), Ok(2));
    let d = chain.decide(lane);
    let included = d.included().unwrap().to_vec();
    assert_eq!(
        (included.clone(), d.ticket_bits()),
        (vec![0, 2], Some(BITS))
    );
    // A plain release refuses a ticketed decision; a plain lane's decision
    // gives no ticket release.
    assert_eq!(
        {
            let o = &mut ops[0];
            o.master.resolve(&o.epoch, &d).err()
        },
        Some(Error::WrongSlot)
    );
    let mut plain = Resolver::new(CHAIN, EPOCH);
    let res = Resolution {
        kind: Kind::OwnChain,
        outcomes: 2,
        deadline: 9,
        verifier: vec![],
    };
    plain.found(31, res).unwrap();
    plain.submit(Kind::OwnChain, 31, 1, &[0], &Named).unwrap();
    plain.commit(1).unwrap();
    let plain = plain.decision(Kind::OwnChain, 31).unwrap();
    assert_eq!(plain.included(), None);
    assert_eq!(
        {
            let o = &mut ops[0];
            o.master.resolve_tickets(&o.epoch, &plain).err()
        },
        Some(Error::WrongSlot)
    );
    let releases = resolve(&mut ops, &d);
    for (o, r) in ops.iter().zip(&releases) {
        let c = o.epoch.commitment();
        assert_eq!(r.verify_exact(&c, lane, BITS, &included), Ok(()));
        assert_eq!(r.tickets(), included);
        assert_eq!(r.cover.len(), 2);
        assert_eq!(
            r.verify_exact(&c, lane, BITS, &[0, 1, 2]),
            Err(Error::WrongTickets)
        );
        assert_eq!(r.verify(&c, tag(30, 1), BITS), Err(Error::WrongSlot));
        assert_eq!(r.verify(&c, lane, BITS + 1), Err(Error::WrongSlot));
        let wire = r.encode().unwrap();
        assert_eq!(TicketRelease::decode(&wire).unwrap(), *r);
        assert!(TicketRelease::decode(&wire[..wire.len() - 1]).is_err());
    }
    // Another member's record does not vouch for this release.
    assert_eq!(
        releases[0].verify(&ops[1].epoch.commitment(), lane, BITS),
        Err(Error::WrongMember)
    );
    for (i, cell) in cells.iter().enumerate() {
        let a = access(&ops, cell.reservation.ticket);
        let got = a.decrypt(b"ctx", &cell.ciphertext, &releases);
        if included.contains(&(i as u32)) {
            assert_eq!(got.unwrap(), format!("order {i}").as_bytes());
            assert_eq!(
                a.decrypt(b"ctx", &cell.ciphertext, &releases[..T - 1]),
                Err(Error::InsufficientReleases)
            );
            // Any T of the members will do, in any order.
            let some: Vec<&TicketRelease> = releases.iter().rev().take(T).collect();
            assert!(a.decrypt(b"ctx", &cell.ciphertext, &some).is_ok());
        } else {
            assert_eq!(got, Err(Error::NotIncluded));
        }
    }
    // A slot seed of another tag never stands in for a ticket release.
    let plain = ops[0].master.release(&ops[0].epoch, tag(31, 0)).unwrap();
    let a = access(&ops, cells[0].reservation.ticket);
    assert_eq!(
        a.decrypt(b"ctx", &cells[0].ciphertext, &[plain]),
        Err(Error::WrongSlot)
    );
}

/// The whole space included: the cover is the tag's node alone, with an
/// empty proof. Nothing included: no release, and the lane is erased all
/// the same.
#[test]
fn release_all_and_release_nothing() {
    let (full, empty) = (tag(40, 0), tag(41, 0));
    let mut ops = operators(1, &[], &[(full, BITS), (empty, BITS)]);
    let o = &mut ops[0];
    let all: Vec<u32> = (0..1 << BITS).collect();
    let r = o.master.ticket_release(&o.epoch, full, &all).unwrap();
    assert_eq!((r.cover.len(), r.cover[0].depth, r.proof.len()), (1, 0, 0));
    assert_eq!(
        r.verify_exact(&o.epoch.commitment(), full, BITS, &all),
        Ok(())
    );
    let mut chain = Chain::new(&[41]);
    let nothing = chain.decide(empty);
    assert_eq!(nothing.included(), Some(&[][..]));
    assert_eq!(o.master.resolve_tickets(&o.epoch, &nothing), Ok(None));
    assert!(!o.master.covers(empty));
    assert_eq!(
        o.master.ticket_release(&o.epoch, empty, &[0]).err(),
        Some(Error::Punctured)
    );
    // Out of range, and a tag without tickets.
    let other = tag(42, 0);
    let p = operators(1, &[other], &[(tag(43, 0), BITS)]).remove(0);
    assert_eq!(
        p.master.ticket_release(&p.epoch, tag(43, 0), &[16]).err(),
        Some(Error::InvalidAccess)
    );
    assert_eq!(
        p.master.ticket_release(&p.epoch, other, &[0]).err(),
        Some(Error::WrongSlot)
    );
    // A master that is not the schedule's publishes nothing.
    let stranger = Master::generate().unwrap();
    assert_eq!(
        stranger.ticket_release(&p.epoch, tag(43, 0), &[1]).err(),
        Some(Error::WrongRoot)
    );
    assert!(
        Master::generate()
            .unwrap()
            .commit_ticketed(0, &[other], &[(other, BITS)])
            .is_err()
    );
    assert!(
        Master::generate()
            .unwrap()
            .commit_ticketed(0, &[], &[(other, MAX_TICKET_BITS + 1)])
            .is_err()
    );
}

/// The cold question for ticketed lanes. An order is sealed to a reserved
/// ticket and the block leaves it out. After finality every operator is
/// corrupted: the adversary holds every master as it then stands, every
/// public schedule and every release. The order stays sealed. Copies of
/// the masters from before the release open it, which is what the erasure
/// removes.
#[test]
fn excluded_tickets_stay_sealed_after_full_corruption() {
    let (lane, fork, next) = (tag(50, 0), tag(50, 1), tag(51, 0));
    let mut ops = operators(N, &[], &[(lane, BITS), (fork, BITS), (next, BITS)]);
    let mut chain = Chain::new(&[50]);
    let (alice, bob) = (Sender::new(1), Sender::new(2));
    let ra = chain.reserve(lane, alice.holder());
    let kept = alice.cell(&ops, ra, b"left out");
    let rb = chain.reserve(lane, bob.holder());
    let taken = bob.cell(&ops, rb, b"included");
    // Alice also seals to her ticket on the other outcome of the lane.
    let on_fork = Ticket::new(fork, BITS, kept.reservation.ticket.index).unwrap();
    let fork_ct = access(&ops, on_fork).encrypt(b"ctx", b"fork").unwrap();
    chain.admit(&taken).unwrap();
    let d = chain.decide(lane);
    let included = d.included().unwrap().to_vec();
    assert_eq!(included, vec![1]);
    let early: Vec<Master> = ops.iter().map(Operator::stolen).collect();
    let releases = resolve(&mut ops, &d);
    let late: Vec<Master> = ops.iter().map(Operator::stolen).collect();

    let excluded = kept.reservation.ticket;
    let a = access(&ops, excluded);
    // What is public opens the included order and not the excluded one.
    let b = access(&ops, taken.reservation.ticket);
    assert_eq!(
        b.decrypt(b"ctx", &taken.ciphertext, &releases).unwrap(),
        b"included"
    );
    assert_eq!(
        a.decrypt(b"ctx", &kept.ciphertext, &releases),
        Err(Error::NotIncluded)
    );
    for r in &releases {
        assert!(r.seed(excluded.index).is_none());
        assert_eq!(r.opening(excluded.index).err(), Some(Error::NotIncluded));
    }
    // The stolen states release nothing for the lane: not the excluded
    // ticket, not the included one again, not the whole space, and nothing
    // on the lane's other outcome.
    let mut reopened = Vec::new();
    for (m, o) in late.iter().zip(&ops) {
        assert!(!m.covers(lane) && !m.covers(fork));
        for (at, set) in [
            (lane, vec![excluded.index]),
            (lane, included.clone()),
            (lane, (0..1 << BITS).collect()),
            (fork, vec![excluded.index]),
        ] {
            match m.ticket_release(&o.epoch, at, &set) {
                Err(e) => assert_eq!(e, Error::Punctured),
                Ok(r) => reopened.push(r),
            }
        }
        assert_eq!(
            m.commit_ticketed(0, &[], &[(lane, BITS)]).err(),
            Some(Error::Punctured)
        );
        // The future is still theirs: the next lane is not resolved yet.
        assert!(m.ticket_release(&o.epoch, next, &[excluded.index]).is_ok());
    }
    assert!(reopened.is_empty(), "a stolen master released a ticket");
    assert_eq!(
        a.decrypt(b"ctx", &kept.ciphertext, &reopened),
        Err(Error::InsufficientReleases)
    );
    let f = access(&ops, on_fork);
    assert!(f.decrypt(b"ctx", &fork_ct, &releases).is_err());
    // Before the erasure the same theft opens the order with T masters and
    // not with T − 1.
    let leaked: Vec<TicketRelease> = early
        .iter()
        .zip(&ops)
        .map(|(m, o)| m.ticket_release(&o.epoch, lane, &[excluded.index]).unwrap())
        .collect();
    assert_eq!(
        a.decrypt(b"ctx", &kept.ciphertext, &leaked[..T - 1]),
        Err(Error::InsufficientReleases)
    );
    assert_eq!(
        a.decrypt(b"ctx", &kept.ciphertext, &leaked[..T]).unwrap(),
        b"left out"
    );
}

/// A small deterministic generator for ticket sets.
fn pick(seed: u32, bits: u8, percent: u32) -> Vec<u32> {
    (0..1u32 << bits)
        .filter(|j| {
            let h = keccak(&[b"pick", &seed.to_le_bytes(), &j.to_le_bytes()]);
            u32::from(h[0]) * 100 < percent * 256
        })
        .collect()
}

/// Against a real master: for many included sets, the nodes of a release
/// derive the key of every included ticket and of no other ticket. Every
/// leaf below every cover node is expanded, so a cover that reached one
/// ticket too many would be caught by the key it regenerates.
#[test]
fn cover_never_derives_a_non_included_ticket() {
    let bits = 6;
    let lane = tag(60, 0);
    let o = operators(1, &[], &[(lane, bits)]).remove(0);
    let c = o.epoch.commitment();
    let published: Vec<PublishedTicketKey> = (0..1 << bits)
        .map(|j| {
            let t = Ticket::new(lane, bits, j).unwrap();
            o.epoch.publish_ticket(t).unwrap()
        })
        .collect();
    let mut sets: Vec<Vec<u32>> = (0..40).map(|s| pick(s, bits, 10 + 2 * s)).collect();
    sets.extend([vec![0], vec![63], (0..32).collect(), (1..64).collect()]);
    sets.push((0..64).filter(|j| j % 2 == 0).collect());
    for set in sets.into_iter().filter(|s| !s.is_empty()) {
        let r = o.master.ticket_release(&o.epoch, lane, &set).unwrap();
        assert_eq!(r.verify_exact(&c, lane, bits, &set), Ok(()));
        assert_eq!(r.tickets(), set);
        let spans = cover(bits, &set).unwrap();
        assert_eq!(spans.len(), r.cover.len());
        let mut derived = 0;
        for (j, p) in published.iter().enumerate() {
            let j = j as u32;
            match r.seed(j) {
                Some(seed) => {
                    assert!(set.contains(&j), "ticket {j} derived, not included");
                    assert_eq!(kem::generate_key_pair(*seed).pk(), &p.key);
                    derived += 1;
                }
                None => assert!(!set.contains(&j), "ticket {j} included, not derived"),
            }
        }
        assert_eq!(derived, set.len());
        // Every opening cut from the release is of an included ticket.
        for &j in set.iter().take(3) {
            let opening = r.opening(j).unwrap();
            assert_eq!(opening.verify(&c, lane), Ok(()));
            assert_eq!(
                ExcludedTicket(opening).verify(&c, lane, &set),
                Err(Error::NotExcluded)
            );
        }
    }
}

/// A release counts for a ticket only if the seed it derives regenerates
/// the key the sender sealed to. A changed node, another member's release
/// under this member's name, and a release for another lane are skipped,
/// and the good ones still open.
#[test]
fn release_is_admitted_only_if_it_regenerates_the_key() {
    let (lane, other) = (tag(70, 0), tag(71, 0));
    let mut ops = operators(N, &[], &[(lane, BITS), (other, BITS)]);
    let ticket = Ticket::new(lane, BITS, 5).unwrap();
    let a = access(&ops, ticket);
    let ct = a.encrypt(b"ctx", b"bid").unwrap();
    let elsewhere: Vec<TicketRelease> = ops
        .iter()
        .map(|o| o.master.ticket_release(&o.epoch, other, &[5]).unwrap())
        .collect();
    let (_, d) = decided_with(&ops, lane, &[4, 5]);
    let good = resolve(&mut ops, &d);
    let mut bent = good[0].clone();
    bent.cover[0].node[0] ^= 1;
    let mut renamed = good[1].clone();
    renamed.member = 0;
    let mut moved = elsewhere[0].clone();
    moved.tag = lane;
    for bad in [bent, renamed, moved] {
        // It fails the vote check as well.
        assert!(bad.verify(&ops[0].epoch.commitment(), lane, BITS).is_err());
        let mut short = vec![bad.clone()];
        short.extend_from_slice(&good[1..T]);
        assert_eq!(a.decrypt(b"ctx", &ct, &short), Err(Error::KeyMismatch));
        let mut enough = vec![bad];
        enough.extend_from_slice(&good[1..]);
        assert_eq!(a.decrypt(b"ctx", &ct, &enough).unwrap(), b"bid");
    }
    assert_eq!(a.decrypt(b"ctx", &ct, &elsewhere), Err(Error::WrongSlot));
    // The same release twice counts once.
    let twice = [good[0].clone(), good[0].clone(), good[1].clone()];
    assert_eq!(a.decrypt(b"ctx", &ct, &twice), Err(Error::DuplicateRelease));
    // A policy over a ticket and a plain tag opens with both kinds.
    let guard = tag(72, 0);
    let g = operators(1, &[guard], &[]).remove(0);
    let both = Access::new(
        vec![
            Roster::ticketed(ticket, &keys(&ops, ticket)).unwrap(),
            Roster::new(
                guard,
                &[(g.epoch.commitment(), g.epoch.publish(guard).unwrap())],
            )
            .unwrap(),
        ],
        &Formula::all(vec![
            Formula::roster(0, T, N as usize),
            Formula::member(1, 0),
        ]),
    )
    .unwrap();
    let ct = both.encrypt(b"ctx", b"guarded").unwrap();
    assert_eq!(
        sealed_to(&ct).unwrap(),
        vec![RosterName::Ticket(ticket), RosterName::Tag(guard)]
    );
    // The header names the sender context too, with no release at hand.
    assert_eq!(sealed_under(&ct, b"ctx"), Ok(true));
    assert_eq!(sealed_under(&ct, b"ctX"), Ok(false));
    assert_eq!(sealed_under(&ct[..60], b"ctx"), Err(Error::InvalidEncoding));
    let seed = g.master.release(&g.epoch, guard).unwrap();
    let mut all: Vec<&dyn Disclosure> = good.iter().map(|r| r as &dyn Disclosure).collect();
    assert_eq!(
        both.decrypt(b"ctx", &ct, &all),
        Err(Error::InsufficientReleases)
    );
    all.push(&seed);
    assert_eq!(both.decrypt(b"ctx", &ct, &all).unwrap(), b"guarded");
}

/// A key server that answers with a key of its own would recognize the
/// order sealed to it. Every fetched key is checked against the member's
/// record, and one bad answer refuses the roster.
#[test]
fn marked_key_is_refused() {
    let lane = tag(80, 0);
    let ops = operators(N, &[], &[(lane, BITS)]);
    let ticket = Ticket::new(lane, BITS, 9).unwrap();
    let honest = keys(&ops, ticket);
    assert!(Roster::ticketed(ticket, &honest).is_ok());
    let marker = *kem::generate_key_pair([7; 64]).pk();
    let mut marked = honest.clone();
    marked[2].1.key = marker;
    assert_eq!(
        Roster::ticketed(ticket, &marked).err(),
        Some(Error::WrongRoot)
    );
    // Another ticket's key, relabelled or not.
    let neighbour = Ticket::new(lane, BITS, 8).unwrap();
    let mut swapped = honest.clone();
    swapped[2].1 = ops[2].epoch.publish_ticket(neighbour).unwrap();
    assert_eq!(
        Roster::ticketed(ticket, &swapped).err(),
        Some(Error::WrongSlot)
    );
    swapped[2].1.ticket = ticket;
    assert_eq!(
        Roster::ticketed(ticket, &swapped).err(),
        Some(Error::WrongRoot)
    );
    // Another member's key for the same ticket.
    let mut borrowed = honest.clone();
    borrowed[2].1 = honest[1].1.clone();
    assert_eq!(
        Roster::ticketed(ticket, &borrowed).err(),
        Some(Error::WrongMember)
    );
    // A changed path, seed commitment or ticket space.
    for change in 0..3 {
        let mut p = honest.clone();
        match change {
            0 => p[0].1.path[1][0] ^= 1,
            1 => p[0].1.seeds[0] ^= 1,
            _ => p[0].1.ticket.bits += 1,
        }
        assert!(Roster::ticketed(ticket, &p).is_err());
    }
    let wire = honest[0].1.encode().unwrap();
    assert_eq!(PublishedTicketKey::decode(&wire).unwrap(), honest[0].1);
    assert!(PublishedTicketKey::decode(&wire[1..]).is_err());
}

/// The admission rule for cells: a ticket enters the block only with a
/// ciphertext that names it and is signed by its recorded holder, once,
/// and only until the lane's outcome is admitted.
#[test]
fn cell_admission_binds_holder_ticket_and_ciphertext() {
    let lane = tag(90, 0);
    let mut ops = operators(N, &[], &[(lane, BITS)]);
    let mut chain = Chain::new(&[90]);
    let (alice, mallory) = (Sender::new(1), Sender::new(9));
    let ra = chain.reserve(lane, alice.holder());
    let rm = chain.reserve(lane, mallory.holder());
    let honest = alice.cell(&ops, ra, b"alice");
    // Mallory cannot enter Alice's ticket under its own key.
    assert_eq!(
        Cell::new(ra, mallory.key(), honest.ciphertext.clone()).err(),
        Some(Error::BadSignature)
    );
    let mut forged = honest.clone();
    forged.signature = mallory.cell(&ops, rm, b"mallory").signature;
    assert_eq!(chain.admit(&forged), Err(Error::BadSignature));
    // Nor with a reservation of its own for that ticket, not on record.
    let claim = Reservation {
        ticket: ra.ticket,
        holder: mallory.holder(),
    };
    let own = access(&ops, ra.ticket).encrypt(b"ctx", b"mallory").unwrap();
    let rival = Cell::new(claim, mallory.key(), own).unwrap();
    assert_eq!(chain.admit(&rival), Err(Error::BadSignature));
    // A copy of Alice's ciphertext does not ride on Mallory's ticket: its
    // header names Alice's.
    assert_eq!(
        Cell::new(rm, mallory.key(), honest.ciphertext.clone()).err(),
        Some(Error::WrongSlot)
    );
    let mut copied = mallory.cell(&ops, rm, b"mallory");
    copied.ciphertext = honest.ciphertext.clone();
    assert_eq!(chain.admit(&copied), Err(Error::BadSignature));
    // A ciphertext that names no ticket of the lane does not enter at all.
    let elsewhere = tag(93, 0);
    let e = operators(1, &[elsewhere], &[]).remove(0);
    let untied = Access::threshold(
        elsewhere,
        1,
        &[(e.epoch.commitment(), e.epoch.publish(elsewhere).unwrap())],
    )
    .unwrap()
    .encrypt(b"ctx", b"untied")
    .unwrap();
    assert_eq!(
        Cell::new(rm, mallory.key(), untied).err(),
        Some(Error::WrongSlot)
    );
    // A signature does not move to another ciphertext.
    let mut altered = honest.clone();
    *altered.ciphertext.last_mut().unwrap() ^= 1;
    assert_eq!(chain.admit(&altered), Err(Error::BadSignature));
    // A ticket nobody reserved.
    let unreserved = Reservation {
        ticket: Ticket::new(lane, BITS, 7).unwrap(),
        holder: alice.holder(),
    };
    let stray = alice.cell(&ops, unreserved, b"x");
    assert_eq!(chain.admit(&stray), Err(Error::BadSignature));
    // A lane the chain never founded, and a lane without tickets.
    let unfounded = Reservation {
        ticket: Ticket::new(tag(95, 0), BITS, 0).unwrap(),
        holder: alice.holder(),
    };
    let g = operators(N, &[], &[(tag(95, 0), BITS)]);
    let ghost = alice.cell(&g, unfounded, b"x");
    assert_eq!(chain.admit(&ghost), Err(Error::WrongLane));
    let res = Resolution {
        kind: Kind::OwnChain,
        outcomes: 2,
        deadline: 9,
        verifier: vec![],
    };
    chain.resolver.found(95, res).unwrap();
    assert_eq!(chain.admit(&ghost), Err(Error::WrongSlot));
    // One cell per ticket.
    assert_eq!(chain.admit(&honest), Ok(0));
    let second = alice.cell(&ops, ra, b"again");
    assert_eq!(chain.admit(&second), Err(Error::TicketTaken));
    // Once the outcome is admitted the lane takes no cell and no
    // reservation, not even in a block that is not yet committed.
    let h = chain.block();
    chain
        .resolver
        .submit(Kind::OwnChain, 90, h, &[0], &Named)
        .unwrap();
    let mine = mallory.cell(&ops, rm, b"late");
    let h = chain.block();
    assert_eq!(chain.resolver.admit_cell(h, &mine), Err(Error::WrongLane));
    let late = Reservation {
        ticket: chain.resolver.next_free(lane).unwrap(),
        holder: mallory.holder(),
    };
    let fund = chain.funds.pay();
    assert_eq!(
        chain.resolver.request(h, &late, &fund, &mut chain.funds),
        Err(Error::WrongLane)
    );
    chain.resolver.commit(h).unwrap();
    let d = chain.resolver.decision(Kind::OwnChain, 90).unwrap();
    assert_eq!(d.included(), Some(&[0][..]));
    // Mallory's ticket was not listed: nothing opens what was sealed to it,
    // and Alice's order opens.
    let releases = resolve(&mut ops, &d);
    assert_eq!(
        access(&ops, rm.ticket).decrypt(b"ctx", &mine.ciphertext, &releases),
        Err(Error::NotIncluded)
    );
    assert_eq!(
        access(&ops, ra.ticket)
            .decrypt(b"ctx", &honest.ciphertext, &releases)
            .unwrap(),
        b"alice"
    );
}

/// One ticket given to two holders. Honest acknowledgers and the chain
/// refuse it. Two receipts for it can exist only if acknowledgers in both
/// quorums signed both, and the pair names them. The test then shows what
/// the evidence is for: on a chain view that holds the second reservation,
/// the first holder's excluded order opens.
#[test]
fn double_assignment_is_evidence() {
    let lane = tag(100, 0);
    let mut ops = operators(N, &[], &[(lane, BITS)]);
    let mut chain = Chain::new(&[100]);
    let (alice, mallory) = (Sender::new(1), Sender::new(9));
    let first = chain.reserve_receipt(lane, alice.holder());
    let ra = first.grants[0].reservation;
    assert_eq!(first.verify(&chain.policy), Ok(()));
    assert_eq!(Receipt::decode(&first.encode()).unwrap(), first);
    let rm = Reservation {
        ticket: ra.ticket,
        holder: mallory.holder(),
    };
    // The chain refuses a second request for the ticket and charges
    // nothing; every acknowledger that acknowledged Alice refuses Mallory.
    let funding = chain.funds.pay();
    let h = chain.block();
    assert_eq!(
        chain.resolver.request(h, &rm, &funding, &mut chain.funds),
        Err(Error::TicketTaken)
    );
    assert!(chain.funds.unspent.contains(&funding));
    for a in &mut chain.acks[..QUORUM] {
        assert_eq!(
            a.ack(&chain.policy, &[grant(rm, funding)], h).err(),
            Some(Error::TicketTaken)
        );
    }
    // Acknowledgers 1, 2 and 3 sign anyway.
    let bad = vec![grant(rm, funding)];
    let second = Receipt::new(bad.clone(), h, signed(1..4, &bad, h));
    assert_eq!(second.verify(&chain.policy), Ok(()));
    // The chain does not take it for Alice's ticket.
    let h = chain.block();
    assert_eq!(
        chain.resolver.acknowledge(h, &second),
        Err(Error::BadSignature)
    );
    let one = |r: &Receipt| r.excerpt(0).unwrap();
    let evidence = DoubleAssignment(one(&first), one(&second));
    assert_eq!(evidence.verify(&chain.policy), Ok(vec![1, 2]));
    assert_eq!(
        DoubleAssignment::decode(&evidence.encode()).unwrap(),
        evidence
    );
    // Not double assignment: one receipt twice, the same holder in another
    // receipt, two tickets. An edited holder breaks the signatures.
    let again = chain.receipt(&first.grants);
    let next = chain.reserve_receipt(lane, mallory.holder());
    for (a, b) in [(&first, &first), (&first, &again), (&first, &next)] {
        assert_eq!(
            DoubleAssignment(one(a), one(b)).verify(&chain.policy),
            Err(Error::NotDoubleAssignment)
        );
    }
    let mut edited = one(&first);
    edited.grant.reservation.holder = mallory.holder();
    assert_eq!(
        DoubleAssignment(one(&first), edited).verify(&chain.policy),
        Err(Error::BadSignature)
    );
    // Another lane's acknowledgers do not vouch for these receipts.
    let others = Admission::new(
        (10..14).map(|i| acknowledger_key(i).0).collect(),
        QUORUM,
        FREEZE,
    )
    .unwrap();
    assert_eq!(evidence.verify(&others), Err(Error::BadSignature));

    // The harm. Alice seals to her ticket and is left out. A chain view
    // that holds Mallory's reservation lists the ticket with Mallory's
    // cell, and every honest member releases it.
    let kept = alice.cell(&ops, ra, b"left out");
    let mut rogue = Chain::new(&[100]);
    rogue.funds.unspent.insert(funding);
    rogue.height = second.height;
    let h = rogue.block();
    rogue
        .resolver
        .request(h, &rm, &funding, &mut rogue.funds)
        .unwrap();
    rogue.resolver.acknowledge(h, &second).unwrap();
    assert_eq!(rogue.admit(&kept), Err(Error::BadSignature));
    rogue.admit(&mallory.cell(&ops, rm, b"decoy")).unwrap();
    let d = rogue.decide(lane);
    let releases = resolve(&mut ops, &d);
    assert_eq!(
        access(&ops, ra.ticket)
            .decrypt(b"ctx", &kept.ciphertext, &releases)
            .unwrap(),
        b"left out"
    );
}

/// Evidence against a member that released more than the block listed, or
/// under two outcomes of one lane.
#[test]
fn over_release_and_fork_release_are_evidence() {
    let (lane, fork, plain, far) = (tag(110, 0), tag(110, 1), tag(110, 2), tag(111, 0));
    let ops = operators(2, &[plain], &[(lane, BITS), (fork, BITS), (far, BITS)]);
    let o = &ops[0];
    let c = o.epoch.commitment();
    let included = vec![2, 3, 9];
    // The operator's cover reaches ticket 8 as well.
    let wide = o
        .master
        .ticket_release(&o.epoch, lane, &[2, 3, 8, 9])
        .unwrap();
    assert_eq!(wide.verify(&c, lane, BITS), Ok(()));
    assert_eq!(
        wide.verify_exact(&c, lane, BITS, &included),
        Err(Error::WrongTickets)
    );
    let evidence = ExcludedTicket(wide.opening(8).unwrap());
    assert_eq!(evidence.verify(&c, lane, &included), Ok(()));
    let wire = evidence.encode().unwrap();
    assert_eq!(ExcludedTicket::decode(&wire).unwrap(), evidence);
    assert_eq!(
        wire.len(),
        4 + Ticket::LEN + 64 + 32 + 32 * BITS as usize + 5 + 32 * 2
    );
    assert_eq!(
        evidence.verify(&c, lane, &[2, 3, 8, 9]),
        Err(Error::NotExcluded)
    );
    assert_eq!(
        evidence.verify(&ops[1].epoch.commitment(), lane, &included),
        Err(Error::WrongMember)
    );
    assert_eq!(evidence.verify(&c, fork, &included), Err(Error::WrongSlot));

    // Two outcomes of one lane: ticket against ticket, ticket against seed.
    let on_lane = Disclosed::Ticket(wide.opening(2).unwrap());
    let on_fork = Disclosed::Ticket(
        o.master
            .ticket_release(&o.epoch, fork, &[2])
            .unwrap()
            .opening(2)
            .unwrap(),
    );
    let seed = Disclosed::Seed(o.master.release(&o.epoch, plain).unwrap());
    let on_far = Disclosed::Ticket(
        o.master
            .ticket_release(&o.epoch, far, &[2])
            .unwrap()
            .opening(2)
            .unwrap(),
    );
    for (a, b) in [(&on_lane, &on_fork), (&on_fork, &seed), (&seed, &on_lane)] {
        let e = TicketEquivocation(a.clone(), b.clone());
        assert_eq!(e.verify(&c), Ok(()));
        assert_eq!(TicketEquivocation::decode(&e.encode().unwrap()).unwrap(), e);
        assert_eq!(
            e.verify(&ops[1].epoch.commitment()),
            Err(Error::WrongMember)
        );
    }
    let other = Disclosed::Ticket(wide.opening(9).unwrap());
    for (a, b) in [
        (&on_lane, &on_lane),
        (&on_lane, &other),
        (&on_lane, &on_far),
    ] {
        assert_eq!(
            TicketEquivocation(a.clone(), b.clone()).verify(&c),
            Err(Error::NotEquivocation)
        );
    }
}

/// The chain checks over-release evidence against its own decision: an
/// opening of a decided-tag ticket outside the finalized list, or of any
/// ticket of an outcome that lost. Openings of listed tickets, and
/// anything before the decision, are refused.
#[test]
fn excluded_ticket_end_to_end() {
    let (lane, fork) = (tag(140, 0), tag(140, 1));
    let mut ops = operators(N, &[], &[(lane, BITS), (fork, BITS)]);
    let mut chain = Chain::new(&[140]);
    let senders: Vec<Sender> = (1..=4).map(Sender::new).collect();
    let rs: Vec<Reservation> = senders
        .iter()
        .map(|s| chain.reserve(lane, s.holder()))
        .collect();
    for i in [0, 1, 3] {
        let cell = senders[i].cell(&ops, rs[i], b"x");
        chain.admit(&cell).unwrap();
    }
    let c = ops[0].epoch.commitment();
    // A member that releases early, before the decision, for ticket 2.
    let early = ops[0]
        .master
        .ticket_release(&ops[0].epoch, lane, &[0, 1, 2, 3])
        .unwrap();
    let ev = ExcludedTicket(early.opening(2).unwrap());
    assert_eq!(
        chain.resolver.verify_excluded(&ev, &c),
        Err(Error::NotDecided)
    );
    let on_fork = ops[0]
        .master
        .ticket_release(&ops[0].epoch, fork, &[0])
        .unwrap();
    let d = chain.decide(lane);
    assert_eq!(d.included(), Some(&[0, 1, 3][..]));
    // Ticket 2 was reserved and never got a cell: its opening is evidence.
    assert_eq!(chain.resolver.verify_excluded(&ev, &c), Ok(()));
    // So is a ticket of the outcome that lost.
    let lost = ExcludedTicket(on_fork.opening(0).unwrap());
    assert_eq!(chain.resolver.verify_excluded(&lost, &c), Ok(()));
    // Against another member's record, it is nothing.
    let c1 = ops[1].epoch.commitment();
    assert_eq!(
        chain.resolver.verify_excluded(&ev, &c1),
        Err(Error::WrongMember)
    );
    // The honest releases give no evidence: every opening is listed.
    let releases = resolve(&mut ops, &d);
    for (o, r) in ops.iter().zip(&releases) {
        let c = o.epoch.commitment();
        assert_eq!(
            r.verify_exact(&c, lane, BITS, d.included().unwrap()),
            Ok(())
        );
        for &j in d.included().unwrap() {
            let ev = ExcludedTicket(r.opening(j).unwrap());
            assert_eq!(
                chain.resolver.verify_excluded(&ev, &c),
                Err(Error::NotExcluded)
            );
        }
    }
    // An opening of a lane the chain does not know, or of a plain lane.
    let mut other = Resolver::new(CHAIN, EPOCH);
    assert_eq!(other.verify_excluded(&ev, &c), Err(Error::WrongLane));
    let res = Resolution {
        kind: Kind::OwnChain,
        outcomes: 2,
        deadline: 9,
        verifier: vec![],
    };
    other.found(140, res).unwrap();
    other.submit(Kind::OwnChain, 140, 1, &[0], &Named).unwrap();
    other.commit(1).unwrap();
    assert_eq!(other.verify_excluded(&ev, &c), Err(Error::WrongSlot));
}

/// ember's early admission rule: a reservation counts if it is funded and
/// holds a receipt from an acknowledgment quorum before the freeze. A
/// ticket is held from its funded request on and admits a cell only once
/// its receipt is on record.
#[test]
fn admission_rule_quorum_freeze_funding() {
    let lane = tag(150, 0);
    let freeze = 20;
    let ops = operators(N, &[], &[(lane, BITS)]);
    let mut chain = Chain::with_freeze(&[150], freeze);
    let s = Sender::new(1);
    // The founding record wants quorums that intersect.
    let keys = |m: u8| (0..m).map(|i| acknowledger_key(i).0).collect::<Vec<_>>();
    for (m, t) in [(4, 2), (4, 5), (3, 1), (0, 0)] {
        assert!(Admission::new(keys(m), t, 9).is_err(), "{m} {t}");
    }
    assert!(Admission::new(keys(3), 2, 9).is_ok());

    // Funding: an unpaid reference holds nothing; a paid one holds the
    // ticket; a reference is charged once; a held ticket is not requested
    // again, and a refused request is not charged.
    let r = Reservation {
        ticket: chain.resolver.next_free(lane).unwrap(),
        holder: s.holder(),
    };
    let h = chain.block();
    assert_eq!(
        chain.resolver.request(h, &r, &[7; 32], &mut chain.funds),
        Err(Error::Unfunded)
    );
    assert_eq!(chain.resolver.holder(r.ticket), None);
    let funding = chain.funds.pay();
    chain
        .resolver
        .request(h, &r, &funding, &mut chain.funds)
        .unwrap();
    assert_eq!(chain.resolver.holder(r.ticket), Some(s.holder()));
    let other = Reservation {
        ticket: chain.resolver.next_free(lane).unwrap(),
        holder: s.holder(),
    };
    assert_eq!(other.ticket.index, 1);
    assert_eq!(
        chain
            .resolver
            .request(h, &other, &funding, &mut chain.funds),
        Err(Error::Unfunded)
    );
    let fresh = chain.funds.pay();
    assert_eq!(
        chain.resolver.request(h, &r, &fresh, &mut chain.funds),
        Err(Error::TicketTaken)
    );
    assert!(chain.funds.unspent.contains(&fresh));

    // Held but not acknowledged: no cell.
    let cell = s.cell(&ops, r, b"bid");
    assert_eq!(chain.admit(&cell), Err(Error::Unacknowledged));

    // Quorum: fewer than QUORUM, a repeated signer, an unsorted list, a
    // signer outside the roster, a bad signature, another date and another
    // funding reference are all refused.
    let good = chain.receipt(&[grant(r, funding)]);
    let mut short = good.clone();
    short.acks.pop();
    let mut repeated = good.clone();
    repeated.acks[1] = repeated.acks[0].clone();
    let mut unsorted = good.clone();
    unsorted.acks.swap(0, 1);
    let mut outside = good.clone();
    outside.acks[2].signer = u16::from(M);
    let mut bent = good.clone();
    bent.acks[0].signature[5] ^= 1;
    let mut moved = good.clone();
    moved.height -= 1;
    let mut refunded = good.clone();
    refunded.grants[0].funding[0] ^= 1;
    let h = chain.block();
    for bad in [
        &short, &repeated, &unsorted, &outside, &bent, &moved, &refunded,
    ] {
        assert_eq!(bad.verify(&chain.policy), Err(Error::BadSignature));
        assert_eq!(chain.resolver.acknowledge(h, bad), Err(Error::BadSignature));
    }
    // A valid receipt for a holder or a funding the chain does not hold.
    let stranger = Reservation {
        ticket: r.ticket,
        holder: [9; 32],
    };
    let of = |g: Grant, at: u64| Receipt::new(vec![g], at, signed(0..QUORUM as u8, &[g], at));
    let unheld = of(grant(stranger, funding), good.height);
    assert_eq!(unheld.verify(&chain.policy), Ok(()));
    assert_eq!(
        chain.resolver.acknowledge(h, &unheld),
        Err(Error::BadSignature)
    );
    let unpaid = of(grant(r, fresh), good.height);
    assert_eq!(
        chain.resolver.acknowledge(h, &unpaid),
        Err(Error::BadSignature)
    );
    // A receipt dated after the block that carries it.
    let ahead = of(grant(r, funding), h + 1);
    assert_eq!(chain.resolver.acknowledge(h, &ahead), Err(Error::Frozen));
    // The good one, and then the cell.
    chain.resolver.acknowledge(h, &good).unwrap();
    assert_eq!(chain.admit(&cell), Ok(0));

    // Freeze: no honest acknowledgment at or after it, no receipt dated at
    // or after it, no request and no receipt in a block at or after it.
    let r2 = Reservation {
        ticket: chain.resolver.next_free(lane).unwrap(),
        holder: s.holder(),
    };
    let f2 = chain.funds.pay();
    chain.height = freeze - 2;
    let h = chain.block();
    chain
        .resolver
        .request(h, &r2, &f2, &mut chain.funds)
        .unwrap();
    assert_eq!(
        chain.acks[0]
            .ack(&chain.policy, &[grant(r2, f2)], freeze)
            .err(),
        Some(Error::Frozen)
    );
    let backdated = of(grant(r2, f2), freeze);
    assert_eq!(backdated.verify(&chain.policy), Err(Error::Frozen));
    let in_time = of(grant(r2, f2), h);
    assert_eq!(in_time.verify(&chain.policy), Ok(()));
    // A grant cut out of a receipt is dated as the receipt is: an excerpt
    // dated at the freeze is refused, alone and as half of the evidence
    // for a double assignment.
    assert_eq!(in_time.excerpt(0).unwrap().verify(&chain.policy), Ok(()));
    assert_eq!(
        backdated.excerpt(0).unwrap().verify(&chain.policy),
        Err(Error::Frozen)
    );
    let twin = Reservation {
        holder: [8; 32],
        ..r2
    };
    let late = of(grant(twin, f2), freeze).excerpt(0).unwrap();
    assert_eq!(
        DoubleAssignment(in_time.excerpt(0).unwrap(), late).verify(&chain.policy),
        Err(Error::Frozen)
    );
    let h = chain.block();
    assert_eq!(h, freeze);
    assert_eq!(chain.resolver.acknowledge(h, &in_time), Err(Error::Frozen));
    let r3 = Reservation {
        ticket: chain.resolver.next_free(lane).unwrap(),
        holder: s.holder(),
    };
    let f3 = chain.funds.pay();
    assert_eq!(
        chain.resolver.request(h, &r3, &f3, &mut chain.funds),
        Err(Error::Frozen)
    );
    // r2 is held and paid for, but never acknowledged: it admits no cell.
    let late = s.cell(&ops, r2, b"late");
    assert_eq!(chain.admit(&late), Err(Error::Unacknowledged));
}

/// One receipt covers a block of reservations with one signature per
/// acknowledger. It is all or nothing: one grant the chain does not hold,
/// one of another lane, or one ticket an acknowledger already gave to
/// somebody else refuses the whole list and leaves no trace. A grant can be
/// shown alone, by its path.
#[test]
fn one_receipt_covers_a_block_of_reservations() {
    let (lane, other) = (tag(100, 0), tag(101, 0));
    let mut chain = Chain::new(&[100, 101]);
    let h = chain.block();
    let mut hold = |t: Tag, i: u8| {
        let r = Reservation {
            ticket: chain.resolver.next_free(t).unwrap(),
            holder: [i; 32],
        };
        let f = chain.funds.pay();
        chain.resolver.request(h, &r, &f, &mut chain.funds).unwrap();
        grant(r, f)
    };
    let grants: Vec<Grant> = (0..5).map(|i| hold(lane, i)).collect();
    let elsewhere = hold(other, 9);
    let receipt = chain.receipt(&grants);
    assert_eq!(receipt.acks.len(), QUORUM);
    assert_eq!(Receipt::decode(&receipt.encode()).unwrap(), receipt);
    // The size: one quorum of signatures, and 110 bytes a reservation.
    let sigs = QUORUM * (2 + pqtr_core::sig::SIG_LEN);
    assert_eq!(receipt.encode().len(), 14 + 5 * Grant::LEN + sigs);

    let h = chain.block();
    // One grant the chain does not hold, in a list the quorum signed.
    let mut wrong = grants.clone();
    wrong[4].reservation.holder = [77; 32];
    let wrong = Receipt::new(wrong.clone(), h, signed(0..QUORUM as u8, &wrong, h));
    assert_eq!(wrong.verify(&chain.policy), Ok(()));
    assert_eq!(
        chain.resolver.acknowledge(h, &wrong),
        Err(Error::BadSignature)
    );
    // Two lanes in one receipt, and no grant at all.
    let two = vec![grants[0], elsewhere];
    let two = Receipt::new(two.clone(), h, signed(0..QUORUM as u8, &two, h));
    assert_eq!(chain.resolver.acknowledge(h, &two), Err(Error::WrongLane));
    let none = Receipt::new(vec![], h, receipt.acks.clone());
    assert!(chain.resolver.acknowledge(h, &none).is_err());
    assert_eq!(none.verify(&chain.policy), Err(Error::InvalidAccess));
    // Neither refusal acknowledged grant 0: its cell is still refused.
    let ops = operators(N, &[], &[(lane, BITS)]);
    let s = Sender::new(1);
    let r = Reservation {
        ticket: chain.resolver.next_free(lane).unwrap(),
        holder: s.holder(),
    };
    let f = chain.funds.pay();
    chain.resolver.request(h, &r, &f, &mut chain.funds).unwrap();
    let mut with = grants[..2].to_vec();
    with.push(grant(r, f));
    let mut half = with.clone();
    half.reverse();
    half[2].funding = [1; 32];
    let half = Receipt::new(half.clone(), h, signed(0..QUORUM as u8, &half, h));
    assert_eq!(
        chain.resolver.acknowledge(h, &half),
        Err(Error::BadSignature)
    );
    let cell = s.cell(&ops, r, b"bid");
    assert_eq!(chain.admit(&cell), Err(Error::Unacknowledged));
    // Reordering, dropping or adding a grant breaks the signatures.
    // Repeating the last of an odd number keeps the root: the count is what
    // tells the lists apart.
    for edit in 0..4 {
        let mut bad = receipt.clone();
        match edit {
            0 => bad.grants.swap(1, 2),
            1 => drop(bad.grants.pop()),
            2 => bad.grants.push(grants[4]),
            _ => bad.grants.push(grant(r, f)),
        }
        assert_eq!(bad.verify(&chain.policy), Err(Error::BadSignature));
    }
    // The good ones.
    let h = chain.block();
    chain.resolver.acknowledge(h, &receipt).unwrap();
    let last = chain.receipt(&with);
    chain.resolver.acknowledge(h, &last).unwrap();
    assert_eq!(chain.admit(&cell), Ok(5));

    // An acknowledger refuses a list with a ticket it gave to another
    // holder, and one that gives a ticket twice, and remembers nothing of
    // either.
    let fresh = Reservation {
        ticket: chain.resolver.next_free(lane).unwrap(),
        holder: [5; 32],
    };
    let mut taken = grants[1];
    taken.reservation.holder = [6; 32];
    let twin = Reservation {
        holder: [7; 32],
        ..fresh
    };
    let at = chain.height;
    let acker = &mut chain.acks[0];
    for bad in [[grant(fresh, f), taken], [grant(fresh, f), grant(twin, f)]] {
        assert_eq!(
            acker.ack(&chain.policy, &bad, at).err(),
            Some(Error::TicketTaken)
        );
    }
    assert!(acker.ack(&chain.policy, &[grant(twin, f)], at).is_ok());

    // An excerpt: every grant verifies alone; its path is part of it.
    for i in 0..5 {
        let e = receipt.excerpt(i).unwrap();
        assert_eq!(e.grant, grants[i]);
        assert_eq!(e.verify(&chain.policy), Ok(()));
        let mut moved = e.clone();
        moved.grant = grants[(i + 1) % 5];
        assert_eq!(moved.verify(&chain.policy), Err(Error::BadSignature));
        let mut rooted = e.clone();
        rooted.root[0] ^= 1;
        assert_eq!(rooted.verify(&chain.policy), Err(Error::BadSignature));
    }
    assert!(receipt.excerpt(5).is_none());
    // Double assignment is found inside larger receipts.
    let list = vec![grant(fresh, f), taken];
    let second = Receipt::new(list.clone(), at, signed(1..4, &list, at));
    let evidence = DoubleAssignment(receipt.excerpt(1).unwrap(), second.excerpt(1).unwrap());
    assert_eq!(evidence.verify(&chain.policy), Ok(vec![1, 2]));
    assert_eq!(
        DoubleAssignment::decode(&evidence.encode()).unwrap(),
        evidence
    );
}

/// Exhausting a lane costs one charge per ticket. A spender that can pay
/// for k reservations holds k tickets and no more; the ticket its unpaid
/// request named stays free for the next sender.
#[test]
fn reservations_cost_their_tickets() {
    let lane = tag(160, 0);
    let mut chain = Chain::new(&[160]);
    let spender = Sender::new(3);
    let budget = 5;
    let mut held = 0;
    for _ in 0..16 {
        let r = Reservation {
            ticket: chain.resolver.next_free(lane).unwrap(),
            holder: spender.holder(),
        };
        let reference = if held < budget {
            chain.funds.pay()
        } else {
            [held as u8; 32]
        };
        let h = chain.block();
        match chain.resolver.request(h, &r, &reference, &mut chain.funds) {
            Ok(()) => held += 1,
            Err(e) => {
                assert_eq!(e, Error::Unfunded);
                break;
            }
        }
    }
    assert_eq!(held, budget);
    assert_eq!(chain.funds.unspent.len(), 0);
    let honest = Sender::new(4);
    let r = chain.reserve(lane, honest.holder());
    assert_eq!(r.ticket.index, budget as u32);
    // A full space hands out nothing more.
    for _ in r.ticket.index + 1..1 << BITS {
        chain.reserve(lane, honest.holder());
    }
    assert_eq!(chain.resolver.next_free(lane), None);
}

/// An honest member releases the cover of the finalized list, once, after
/// its commit. From everything it published, nobody assembles evidence
/// against it.
#[test]
fn honest_member_is_never_framed() {
    let (lane, far) = (tag(120, 0), tag(121, 0));
    let mut ops = operators(2, &[], &[(lane, BITS), (far, BITS)]);
    let c = ops[0].epoch.commitment();
    let included = vec![0, 1, 2, 3, 6, 12, 13];
    let far_set = vec![5];
    let published: Vec<PublishedTicketKey> = (0..1 << BITS)
        .map(|j| {
            ops[0]
                .epoch
                .publish_ticket(Ticket::new(lane, BITS, j).unwrap())
                .unwrap()
        })
        .collect();
    let (_, d) = decided_with(&ops, lane, &included);
    let release = resolve(&mut ops[..1], &d).remove(0);
    let (_, d) = decided_with(&ops, far, &far_set);
    let far_release = resolve(&mut ops[..1], &d).remove(0);
    assert_eq!(release.verify_exact(&c, lane, BITS, &included), Ok(()));

    // Every opening that exists is of an included ticket.
    let openings: Vec<TicketOpening> = included
        .iter()
        .map(|&j| release.opening(j).unwrap())
        .collect();
    for o in &openings {
        assert_eq!(o.verify(&c, lane), Ok(()));
        assert_eq!(
            ExcludedTicket(o.clone()).verify(&c, lane, &included),
            Err(Error::NotExcluded)
        );
        assert_eq!(TicketOpening::decode(&o.encode().unwrap()).unwrap(), *o);
    }
    // Relabelled as an excluded ticket, with or without a neighbour's path,
    // an opening no longer verifies. Nor does a changed seed, a changed
    // key commitment, or another ticket space.
    for j in (0..1u32 << BITS).filter(|j| !included.contains(j)) {
        assert_eq!(release.opening(j).err(), Some(Error::NotIncluded));
        for o in &openings {
            let mut forged = o.clone();
            forged.ticket.index = j;
            assert_eq!(
                ExcludedTicket(forged).verify(&c, lane, &included),
                Err(Error::WrongRoot)
            );
        }
    }
    for change in 0..4 {
        let mut forged = openings[4].clone();
        match change {
            0 => forged.seed[63] ^= 1,
            1 => forged.keys[0] ^= 1,
            2 => forged.path[0][0] ^= 1,
            _ => forged.ticket.bits -= 1,
        }
        forged.ticket.index = 7;
        assert!(ExcludedTicket(forged).verify(&c, lane, &included).is_err());
    }
    // An opening of another lane's included ticket, presented for this one.
    let stray = far_release.opening(5).unwrap();
    assert_eq!(
        ExcludedTicket(stray.clone()).verify(&c, lane, &included),
        Err(Error::WrongSlot)
    );
    let mut moved = stray.clone();
    moved.ticket.tag = lane;
    assert_eq!(
        ExcludedTicket(moved).verify(&c, lane, &included),
        Err(Error::WrongRoot)
    );

    // Two disclosures under one tag, or under two lanes, are not evidence
    // of anything.
    let pairs = [
        (openings[0].clone(), openings[5].clone()),
        (openings[0].clone(), openings[0].clone()),
        (openings[0].clone(), stray.clone()),
    ];
    for (a, b) in pairs {
        assert_eq!(
            TicketEquivocation(Disclosed::Ticket(a), Disclosed::Ticket(b)).verify(&c),
            Err(Error::NotEquivocation)
        );
    }
    // Its seeds generate its keys, and its release and its published keys
    // show one leaf.
    for &j in &included {
        let fraud = TicketFraud::new(&release, &published[j as usize]).unwrap();
        assert_eq!(fraud.verify(&c), Err(Error::NotFraud));
        assert_eq!(
            TicketFraud::decode(&fraud.encode().unwrap()).unwrap(),
            fraud
        );
        let mut wrong = fraud.clone();
        wrong.key_hash[0] ^= 1;
        assert_eq!(wrong.verify(&c), Err(Error::WrongRoot));
    }
    let same = DuplicateSlot(release.leaf().unwrap(), published[0].leaf().unwrap());
    assert_eq!(same.verify(&c), Err(Error::NotDuplicate));
    // A ticket release is not a slot release of the same leaf, so the pair
    // of leaf openings cannot be recast as an equivocation of seeds.
    let leaf = release.leaf().unwrap();
    assert_eq!(leaf.verify(&c, lane), Ok(()));
}

/// The default space: 4,096 tickets, a quarter of them included. A prefix
/// costs one node and two hashes; a scattered set costs most of a node per
/// ticket.
/// A sealed lane: ticketed, closed by the clock, never released. Owners
/// reserve and post cells as on any ticketed lane and the decision lists
/// the tickets. A member takes a ticket's seed for its own use while the
/// lane is open. The release rule publishes nothing and erases the lane;
/// asking for a release is refused; a seed that gets out is evidence.
#[test]
fn sealed_lane_is_never_released() {
    let sealed = |lane: u64| Tag::new(Kind::Sealed, tag(lane, 0).slot);
    let t = sealed(5);
    let plain = tag(6, 1);
    // A sealed tag has tickets or it is refused, by the member and the chain.
    let m = Master::generate().unwrap();
    assert_eq!(m.commit(0, &[t]).err(), Some(Error::InvalidEpoch));
    let mut ops = operators(N, &[], &[(t, BITS), (plain, BITS)]);
    let res = |kind, outcomes| Resolution { kind, outcomes, deadline: 50, verifier: vec![] };
    let mut chain = Chain::new(&[plain.lane()]);
    assert_eq!(chain.resolver.found(5, res(Kind::Sealed, 1)).err(), Some(Error::InvalidAccess));
    let two = chain.resolver.found_ticketed(5, res(Kind::Sealed, 2), BITS, chain.policy.clone());
    assert_eq!(two.err(), Some(Error::InvalidAccess));
    chain.resolver.found_ticketed(5, res(Kind::Sealed, 1), BITS, chain.policy.clone()).unwrap();

    // Three tickets reserved, cells for 0 and 2.
    let mut reserved = vec![];
    for j in 0..3u8 {
        let s = Sender::new(40 + j);
        let r = chain.reserve(t, s.holder());
        assert_eq!(r.ticket.index, u32::from(j));
        if j != 1 {
            let one = Access::ticket_threshold(r.ticket, 1, &keys(&ops, r.ticket)).unwrap();
            chain.admit(&s.sign(r, one.encrypt(b"ctx", b"x").unwrap())).unwrap();
        }
        reserved.push(r.ticket);
    }
    // While the lane is open each member derives its own keys, and they
    // are the published ones. Nothing else of the master gives them.
    for o in &ops {
        for &ticket in &reserved {
            let seed = o.master.sealed_seed(&o.epoch, ticket).unwrap();
            let published = o.epoch.publish_ticket(ticket).unwrap();
            assert_eq!(*kem::generate_key_pair(*seed).pk(), published.key);
            // The leaf commits no seed: the field is the fixed value.
            assert_eq!(published.seeds, sealed_seeds());
        }
        // The whole leaf follows from the public keys: a column made of the
        // key hashes and the fixed value opens it. A released ticketed tag
        // commits its seed leaves there.
        let column = TicketColumn {
            member: o.epoch.commitment().member,
            tag: t,
            bits: BITS,
            key_hashes: (0..1u32 << BITS)
                .map(|j| {
                    keccak(&[&o
                        .epoch
                        .publish_ticket(Ticket::new(t, BITS, j).unwrap())
                        .unwrap()
                        .key])
                })
                .collect(),
            seeds: sealed_seeds(),
            slot: o.epoch.publish_ticket(reserved[0]).unwrap().slot,
        };
        assert_eq!(column.verify(&o.epoch.commitment(), t, BITS), Ok(()));
        assert_eq!(o.epoch.publish_column(t).unwrap(), column);
        assert_ne!(o.epoch.publish_column(plain).unwrap().seeds, sealed_seeds());
        // Not for a ticketed tag that is released, a ticket outside the
        // space, or another member's epoch.
        let other = Ticket::new(plain, BITS, 0).unwrap();
        assert_eq!(o.master.sealed_seed(&o.epoch, other).err(), Some(Error::WrongSlot));
        let wide = Ticket { bits: BITS + 1, ..reserved[0] };
        assert_eq!(o.master.sealed_seed(&o.epoch, wide).err(), Some(Error::WrongSlot));
        assert_eq!(o.master.ticket_release(&o.epoch, t, &[0, 2]).err(), Some(Error::NotReleasable));
        assert_eq!(o.master.release(&o.epoch, t).err(), Some(Error::NotReleasable));
    }
    let stranger = Master::generate().unwrap();
    assert_eq!(stranger.sealed_seed(&ops[0].epoch, reserved[0]).err(), Some(Error::WrongRoot));

    // Evidence cannot close the lane; the clock does, and the block is
    // committed before anyone acts on it.
    struct Closer;
    impl Evidence for Closer {
        fn kind(&self) -> Kind {
            Kind::Sealed
        }
        fn outcome(&self, _: &[u8], _: Tag, _: &[u8]) -> Option<u32> {
            Some(0)
        }
    }
    let h = chain.block();
    assert_eq!(
        chain.resolver.submit(Kind::Sealed, 5, h, &[0], &Closer).err(),
        Some(Error::RejectedEvidence)
    );
    assert_eq!(chain.resolver.decision(Kind::Sealed, 5), Err(Error::NotDecided));
    assert_eq!(chain.resolver.tick(50).unwrap(), vec![t]);
    chain.resolver.commit(50).unwrap();
    let d = chain.resolver.decision(Kind::Sealed, 5).unwrap();
    assert_eq!((d.tag(), d.included()), (t, Some(&[0u32, 2][..])));

    // A seed that a member lets out: anyone makes the evidence from the
    // published key. A seed of another ticket, or of a released kind, is none.
    let leaked = *ops[1].master.sealed_seed(&ops[1].epoch, reserved[2]).unwrap();
    let c = ops[1].epoch.commitment();
    let key = ops[1].epoch.publish_ticket(reserved[2]).unwrap();
    let evidence = SealedOpening { key, seed: leaked };
    assert_eq!(evidence.verify(&c), Ok(()));
    assert_eq!(chain.resolver.verify_sealed(&evidence, &c), Ok(()));
    assert_eq!(SealedOpening::decode(&evidence.encode().unwrap()), Ok(evidence.clone()));
    assert_eq!(evidence.verify(&ops[0].epoch.commitment()), Err(Error::WrongMember));
    let wrong = SealedOpening { key: ops[1].epoch.publish_ticket(reserved[0]).unwrap(), seed: leaked };
    assert_eq!(wrong.verify(&c), Err(Error::KeyMismatch));
    let open_kind = Ticket::new(plain, BITS, 0).unwrap();
    let released = ops[1].master.ticket_release(&ops[1].epoch, plain, &[0]).unwrap();
    let public = SealedOpening {
        key: ops[1].epoch.publish_ticket(open_kind).unwrap(),
        seed: *released.seed(0).unwrap(),
    };
    assert_eq!(public.verify(&c), Err(Error::NotSealed));
    assert_eq!(chain.resolver.verify_sealed(&public, &c), Err(Error::NotSealed));

    // The standard release rule on the decision: nothing comes out, and
    // the lane is gone from every master.
    for o in &mut ops {
        assert_eq!(o.master.resolve_tickets(&o.epoch, &d), Ok(None));
        assert_eq!(o.master.sealed_seed(&o.epoch, reserved[0]).err(), Some(Error::Punctured));
        assert!(!o.master.covers(t));
        // The other lane is untouched.
        assert!(o.master.ticket_release(&o.epoch, plain, &[1]).is_ok());
    }
}

#[test]
fn default_space_prefix_and_scattered() {
    let lane = tag(130, 0);
    let o = operators(1, &[], &[(lane, TICKET_BITS)]).remove(0);
    let c = o.epoch.commitment();
    let prefix: Vec<u32> = (0..1024).collect();
    let r = o.master.ticket_release(&o.epoch, lane, &prefix).unwrap();
    assert_eq!((r.cover.len(), r.proof.len()), (1, 2));
    assert_eq!(r.verify_exact(&c, lane, TICKET_BITS, &prefix), Ok(()));
    assert_eq!(
        r.encode().unwrap().len(),
        4 + 41 + 1 + 4 + 37 + 4 + 64 + 32 + 5
    );
    let holes: Vec<u32> = (0..1024).filter(|j| j % 128 != 77).collect();
    let r = o.master.ticket_release(&o.epoch, lane, &holes).unwrap();
    assert_eq!(r.verify_exact(&c, lane, TICKET_BITS, &holes), Ok(()));
    assert_eq!(r.tickets(), holes);
    let scattered = pick(1, TICKET_BITS, 25);
    let r = o.master.ticket_release(&o.epoch, lane, &scattered).unwrap();
    assert_eq!(r.verify_exact(&c, lane, TICKET_BITS, &scattered), Ok(()));
    assert!(r.cover.len() > scattered.len() / 2 && r.cover.len() < scattered.len());
    let t = Ticket::new(lane, TICKET_BITS, scattered[17]).unwrap();
    let a = Access::ticket_threshold(t, 1, &[(c, o.epoch.publish_ticket(t).unwrap())]).unwrap();
    let ct = a.encrypt(b"", b"x").unwrap();
    assert_eq!(a.decrypt(b"", &ct, &[r]).unwrap(), b"x");
}

/// The wire contract against an independent implementation
/// (research/vectors.py: hashlib SHAKE256, PyCryptodome Keccak-256, kyber-py
/// key derivation). The schedule of tests/protocol.rs with its middle tag
/// ticketed, 8 tickets, and tickets 2, 3 and 5 included.
#[test]
fn ticket_vector() {
    let (first, lane, last) = (tag(100, 0), tag(100, 1), tag(101, 1));
    let m = Master::from_secret(Zeroizing::new([0x31; 32]));
    let e = m.commit_ticketed(10, &[first, last], &[(lane, 3)]).unwrap();
    let c = e.commitment();
    let hex = |h: [u8; 32]| h.iter().map(|x| format!("{x:02x}")).collect::<String>();
    assert_eq!(
        hex(c.root),
        "6e0ed9a82939d2608fe1577b3253c2d31ca285c2d9a0af4356038d08d25682e9"
    );
    let release = m.ticket_release(&e, lane, &[5, 2, 3]).unwrap();
    let spans: Vec<(u8, u32)> = release.cover.iter().map(|n| (n.depth, n.index)).collect();
    assert_eq!((spans, release.proof.len()), (vec![(2, 1), (3, 5)], 3));
    let wire = release.encode().unwrap();
    // 91 + 37 * 2 + 32 * (3 + 2) bytes.
    assert_eq!(wire.len(), 325);
    assert_eq!(
        hex(keccak(&[&wire])),
        "62672e34bea13807da7f4fa4389048ab54808a683093863903f394cfc816b946"
    );
    let opening = release.opening(5).unwrap().encode().unwrap();
    assert_eq!(opening.len(), 151 + 32 * (3 + 2));
    assert_eq!(
        hex(keccak(&[&opening])),
        "de7be8318e1734c628bef0d0b55ceb75e603c5034e7eeccc680f160cad1e89a8"
    );
    let ticket = Ticket::new(lane, 3, 5).unwrap();
    let published = e.publish_ticket(ticket).unwrap().encode().unwrap();
    assert_eq!(published.len(), 1271 + 32 * (3 + 2));
    assert_eq!(
        hex(keccak(&[&published])),
        "8e026b52cb1eae597ec1261285542168d045bdb7b6799a6229447323b8d68bba"
    );
    // No single changed byte and no truncation of a release passes.
    for i in 0..wire.len() {
        let mut forged = wire.clone();
        forged[i] ^= 1;
        assert!(
            TicketRelease::decode(&forged)
                .and_then(|r| r.verify(&c, lane, 3))
                .is_err(),
            "offset {i}"
        );
        assert!(TicketRelease::decode(&wire[..i]).is_err());
    }
    assert!(TicketRelease::decode(&[wire, vec![0]].concat()).is_err());
    for i in 0..opening.len() {
        let mut forged = opening.clone();
        forged[i] ^= 1;
        assert!(
            TicketOpening::decode(&forged)
                .and_then(|o| o.verify(&c, lane))
                .is_err(),
            "offset {i}"
        );
    }
}
