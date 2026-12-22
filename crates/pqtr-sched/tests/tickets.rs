//! Ticketed lanes end to end: reservation, sealing to ticket keys, release
//! of the minimal cover, opening, erasure and evidence.
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{
    keccak,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::*;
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

struct Sender {
    vk: VerifyKey,
    sk: SigningKey,
}

impl Sender {
    fn new(seed: u8) -> Self {
        let (vk, sk) = sig::keygen(&[seed; 32]);
        Self { vk, sk }
    }
    fn holder(&self) -> [u8; 32] {
        admission_key(&self.vk)
    }
    /// Seal a payload to the reserved ticket and sign it into a cell.
    fn cell(&self, ops: &[Operator], r: Reservation, payload: &[u8]) -> Cell {
        let ct = access(ops, r.ticket).encrypt(b"ctx", payload).unwrap();
        Cell::new(r, &self.vk, &self.sk, ct).unwrap()
    }
}

fn resolve(ops: &mut [Operator], at: Tag, included: &[u32]) -> Vec<TicketRelease> {
    ops.iter_mut()
        .map(|o| {
            o.master
                .resolve_tickets(&o.epoch, at, included)
                .unwrap()
                .unwrap()
        })
        .collect()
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
    let mut book = TicketBook::new(lane, BITS).unwrap();
    let senders: Vec<Sender> = (1..=3).map(Sender::new).collect();
    let cells: Vec<Cell> = senders
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let r = book.reserve(s.holder()).unwrap();
            assert_eq!(r.ticket.index, i as u32);
            s.cell(&ops, r, format!("order {i}").as_bytes())
        })
        .collect();
    for c in &cells {
        assert_eq!(
            sealed_to(&c.ciphertext).unwrap(),
            vec![(lane, Some(c.reservation.ticket))]
        );
        assert_eq!(Cell::decode(&c.encode()).unwrap(), *c);
    }
    // The block takes the first and the third.
    assert_eq!(book.admit(&cells[0]), Ok(0));
    assert_eq!(book.admit(&cells[2]), Ok(2));
    let included = book.finalize();
    assert_eq!(included, vec![0, 2]);
    let releases = resolve(&mut ops, lane, &included);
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
    let r = o
        .master
        .resolve_tickets(&o.epoch, full, &all)
        .unwrap()
        .unwrap();
    assert_eq!((r.cover.len(), r.cover[0].depth, r.proof.len()), (1, 0, 0));
    assert_eq!(
        r.verify_exact(&o.epoch.commitment(), full, BITS, &all),
        Ok(())
    );
    assert_eq!(o.master.resolve_tickets(&o.epoch, empty, &[]), Ok(None));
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
    let mut book = TicketBook::new(lane, BITS).unwrap();
    let (alice, bob) = (Sender::new(1), Sender::new(2));
    let kept = alice.cell(&ops, book.reserve(alice.holder()).unwrap(), b"left out");
    let taken = bob.cell(&ops, book.reserve(bob.holder()).unwrap(), b"included");
    // Alice also seals to her ticket on the other outcome of the lane.
    let on_fork = Ticket::new(fork, BITS, kept.reservation.ticket.index).unwrap();
    let fork_ct = access(&ops, on_fork).encrypt(b"ctx", b"fork").unwrap();
    book.admit(&taken).unwrap();
    let included = book.finalize();
    assert_eq!(included, vec![1]);
    let early: Vec<Master> = ops.iter().map(Operator::stolen).collect();
    let releases = resolve(&mut ops, lane, &included);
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
    let good = resolve(&mut ops, lane, &[4, 5]);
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
        vec![(lane, Some(ticket)), (guard, None)]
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

/// The admission rule: a ticket enters the block only with a ciphertext
/// that names it and is signed by its holder, once.
#[test]
fn cell_admission_binds_holder_ticket_and_ciphertext() {
    let lane = tag(90, 0);
    let mut ops = operators(N, &[], &[(lane, BITS)]);
    let mut book = TicketBook::new(lane, BITS).unwrap();
    let (alice, mallory) = (Sender::new(1), Sender::new(9));
    let ra = book.reserve(alice.holder()).unwrap();
    let rm = book.reserve(mallory.holder()).unwrap();
    let honest = alice.cell(&ops, ra, b"alice");
    // Mallory cannot enter Alice's ticket under its own key.
    assert_eq!(
        Cell::new(ra, &mallory.vk, &mallory.sk, honest.ciphertext.clone()).err(),
        Some(Error::BadSignature)
    );
    let mut forged = honest.clone();
    forged.key = mallory.vk.bytes();
    assert_eq!(book.admit(&forged), Err(Error::BadSignature));
    // Nor with a reservation of its own for that ticket.
    let claim = Reservation {
        ticket: ra.ticket,
        holder: mallory.holder(),
    };
    let own = access(&ops, ra.ticket).encrypt(b"ctx", b"mallory").unwrap();
    let rival = Cell::new(claim, &mallory.vk, &mallory.sk, own).unwrap();
    assert_eq!(book.admit(&rival), Err(Error::BadSignature));
    // A copy of Alice's ciphertext does not ride on Mallory's ticket: its
    // header names Alice's.
    assert_eq!(
        Cell::new(rm, &mallory.vk, &mallory.sk, honest.ciphertext.clone()).err(),
        Some(Error::WrongSlot)
    );
    let mut copied = mallory.cell(&ops, rm, b"mallory");
    copied.ciphertext = honest.ciphertext.clone();
    assert_eq!(book.admit(&copied), Err(Error::BadSignature));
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
        Cell::new(rm, &mallory.vk, &mallory.sk, untied).err(),
        Some(Error::WrongSlot)
    );
    // A signature does not move to another ciphertext or ticket.
    let mut altered = honest.clone();
    *altered.ciphertext.last_mut().unwrap() ^= 1;
    assert_eq!(book.admit(&altered), Err(Error::BadSignature));
    // A ticket nobody reserved, and another lane's book.
    let unreserved = Reservation {
        ticket: Ticket::new(lane, BITS, 7).unwrap(),
        holder: alice.holder(),
    };
    let stray = alice.cell(&ops, unreserved, b"x");
    assert_eq!(book.admit(&stray), Err(Error::BadSignature));
    let mut elsewhere = TicketBook::new(tag(91, 0), BITS).unwrap();
    elsewhere.reserve(alice.holder()).unwrap();
    assert_eq!(elsewhere.admit(&honest), Err(Error::WrongSlot));
    // One cell per ticket.
    assert_eq!(book.admit(&honest), Ok(0));
    let second = alice.cell(&ops, ra, b"again");
    assert_eq!(book.admit(&second), Err(Error::TicketTaken));
    assert_eq!(book.included(), vec![0]);
    let included = book.finalize();
    let mine = mallory.cell(&ops, rm, b"late");
    assert_eq!(book.admit(&mine), Err(Error::WrongLane));
    assert_eq!(book.reserve(mallory.holder()).err(), Some(Error::WrongLane));
    // Mallory's ticket was not listed: its release does not exist, and a
    // release for Alice's ticket opens nothing sealed to Mallory's.
    let releases = resolve(&mut ops, lane, &included);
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
    // Tickets go out lowest first, around one taken out of turn, and a
    // full space refuses further reservations.
    let mut small = TicketBook::new(tag(92, 0), 1).unwrap();
    let r = small.reserve_at(1, alice.holder()).unwrap();
    assert_eq!(Reservation::decode(&r.encode()).unwrap(), r);
    assert_eq!(small.reserve(alice.holder()).unwrap().ticket.index, 0);
    assert_eq!(
        small.reserve(alice.holder()).err(),
        Some(Error::TicketTaken)
    );
}

/// One ticket given to two holders. The book refuses it. A proposer that
/// signs both receipts has made evidence against itself, and the test shows
/// what the evidence is for: on a chain that honoured the second receipt,
/// the first holder's excluded order opens.
#[test]
fn double_assignment_is_evidence() {
    let lane = tag(100, 0);
    let mut ops = operators(N, &[], &[(lane, BITS)]);
    let (proposer_vk, proposer_sk) = sig::keygen(&[77; 32]);
    let (other_vk, _) = sig::keygen(&[78; 32]);
    let (alice, mallory) = (Sender::new(1), Sender::new(9));
    let mut book = TicketBook::new(lane, BITS).unwrap();
    let ra = book.reserve(alice.holder()).unwrap();
    assert_eq!(
        book.reserve_at(ra.ticket.index, mallory.holder()).err(),
        Some(Error::TicketTaken)
    );
    assert_eq!(
        book.reserve_at(ra.ticket.index, alice.holder()).err(),
        Some(Error::TicketTaken)
    );
    assert_eq!(book.holder(ra.ticket.index), Some(alice.holder()));
    let first = Receipt::issue(ra, &proposer_sk);
    assert_eq!(first.verify(&proposer_vk), Ok(()));
    assert_eq!(first.verify(&other_vk), Err(Error::BadSignature));
    let rm = Reservation {
        ticket: ra.ticket,
        holder: mallory.holder(),
    };
    let second = Receipt::issue(rm, &proposer_sk);
    let evidence = DoubleAssignment(first.clone(), second.clone());
    assert_eq!(evidence.verify(&proposer_vk), Ok(()));
    assert_eq!(evidence.verify(&other_vk), Err(Error::BadSignature));
    assert_eq!(
        DoubleAssignment::decode(&evidence.encode()).unwrap(),
        evidence
    );
    assert_eq!(Receipt::decode(&first.encode()).unwrap(), first);
    // What is not double assignment: the same receipt twice, the same
    // holder again, two tickets, and a receipt whose holder was edited.
    let again = Receipt::issue(ra, &proposer_sk);
    let next = Receipt::issue(book.reserve(mallory.holder()).unwrap(), &proposer_sk);
    for (a, b) in [(&first, &first), (&first, &again), (&first, &next)] {
        assert_eq!(
            DoubleAssignment(a.clone(), b.clone()).verify(&proposer_vk),
            Err(Error::NotDoubleAssignment)
        );
    }
    let mut edited = first.clone();
    edited.reservation.holder = mallory.holder();
    assert_eq!(
        DoubleAssignment(first.clone(), edited).verify(&proposer_vk),
        Err(Error::BadSignature)
    );

    // The harm. Alice seals to her ticket and is left out. A chain that
    // honours the second receipt lists the ticket with Mallory's cell.
    let kept = alice.cell(&ops, ra, b"left out");
    let mut rogue = TicketBook::new(lane, BITS).unwrap();
    rogue.reserve_at(rm.ticket.index, mallory.holder()).unwrap();
    assert_eq!(rogue.admit(&kept), Err(Error::BadSignature));
    rogue.admit(&mallory.cell(&ops, rm, b"decoy")).unwrap();
    let releases = resolve(&mut ops, lane, &rogue.finalize());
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
    let release = resolve(&mut ops[..1], lane, &included).remove(0);
    let far_release = resolve(&mut ops[..1], far, &far_set).remove(0);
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
