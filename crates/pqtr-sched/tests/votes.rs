//! One-time votes at (epoch, height, view, kind) positions of the seed
//! tree: one use per position, erasure at each decided height and at the
//! handover, evidence for two uses of one position, and restarts at every
//! point between erasure and send.
use pqtr_core::durable::{MemStore, Name, Record, Store, every_crash_point};
use pqtr_core::{Hash, Slot, keccak};
use pqtr_sched::*;
use zeroize::Zeroizing;

const MEMBER: u32 = 7;

fn layout(w: Winternitz) -> Layout {
    Layout {
        chain_id: 1,
        epoch: 3,
        first: 100,
        heights: 4,
        views: 3,
        w,
    }
}

fn master() -> Master {
    Master::from_secret(Zeroizing::new([11; 32]))
}

fn at(height: u64, view: u32, kind: VoteKind) -> Position {
    Position { height, view, kind }
}

/// Records every persisted state; a restart reads the last one.
#[derive(Default)]
struct Disk(Vec<Vec<u8>>);

impl Durable for Disk {
    fn persist(&mut self, state: &[u8]) -> std::io::Result<()> {
        self.0.push(state.to_vec());
        Ok(())
    }
}

/// The name of the one record a member keeps: its master.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct State;

impl Name for State {
    fn name(&self) -> String {
        "master".into()
    }
    fn parse(name: &str) -> Option<Self> {
        (name == "master").then_some(State)
    }
}

fn digest(s: &str) -> Hash {
    keccak(&[s.as_bytes()])
}

#[test]
fn votes_verify_at_their_position_only() {
    for w in [Winternitz::W16, Winternitz::W32, Winternitz::W256] {
        let mut m = master();
        let voter = Voter::new(&m, MEMBER, layout(w)).unwrap();
        let record = voter.record();
        let p = at(101, 2, VoteKind::Notarize);
        let d = digest("block");
        let v = voter
            .vote(&mut m, p, Some(&d), &mut Disk::default())
            .unwrap();
        assert_eq!(record.verify(&v), Ok(Some(d)));
        assert_eq!(Vote::decode(&v.encode().unwrap(), w).unwrap(), v);
        assert!(Vote::decode(&v.encode().unwrap()[1..], w).is_err());
        // Another digest, member, position or record: refused.
        let mut other = v.clone();
        if let Body::Signed { digest, .. } = &mut other.body {
            *digest = digest_of("other");
        }
        // Either the new digest's digits miss the fixed sum, or the chains
        // walk to other ends.
        assert!(matches!(
            record.verify(&other),
            Err(Error::BadSignature | Error::WrongRoot)
        ));
        let mut moved = v.clone();
        moved.position.view = 1;
        assert!(record.verify(&moved).is_err());
        let mut renamed = v.clone();
        renamed.member += 1;
        assert_eq!(record.verify(&renamed), Err(Error::WrongMember));
        // A signature of another parameter is refused as such.
        let other_w = if w == Winternitz::W16 {
            Winternitz::W32
        } else {
            Winternitz::W16
        };
        let mut m2 = master();
        let v2 = Voter::new(&m2, MEMBER, layout(other_w))
            .unwrap()
            .vote(&mut m2, p, Some(&d), &mut Disk::default())
            .unwrap();
        assert_eq!(record.verify(&v2), Err(Error::BadSignature));
        let elsewhere = Voter::new(
            &Master::from_secret(Zeroizing::new([12; 32])),
            MEMBER,
            layout(w),
        )
        .unwrap()
        .record();
        assert!(elsewhere.verify(&v).is_err());
        // A digest-free vote is the position's seed.
        let f = voter
            .vote(
                &mut m,
                at(101, 2, VoteKind::Finalize),
                None,
                &mut Disk::default(),
            )
            .unwrap();
        assert!(matches!(f.body, Body::Seed(_)));
        assert_eq!(record.verify(&f), Ok(None));
        let mut bent = f.clone();
        if let Body::Seed(s) = &mut bent.body {
            s[0] ^= 1;
        }
        assert_eq!(record.verify(&bent), Err(Error::WrongRoot));
        // A body of the wrong kind for the position.
        let mut swapped = f.clone();
        swapped.position.kind = VoteKind::Notarize;
        assert_eq!(record.verify(&swapped), Err(Error::WrongSlot));
    }
}

fn digest_of(s: &str) -> Hash {
    digest(s)
}

#[test]
fn a_position_is_used_once() {
    let mut m = master();
    let voter = Voter::new(&m, MEMBER, layout(Winternitz::W16)).unwrap();
    let p = at(100, 0, VoteKind::Notarize);
    voter
        .vote(&mut m, p, Some(&digest("a")), &mut Disk::default())
        .unwrap();
    assert!(!voter.holds(&m, p));
    assert_eq!(
        voter
            .vote(&mut m, p, Some(&digest("b")), &mut Disk::default())
            .err(),
        Some(Error::Punctured)
    );
    assert_eq!(
        voter.forge(&m, p, &digest("b")).err(),
        Some(Error::Punctured)
    );
    // Only that position: the next view and the other kinds are intact.
    assert!(voter.holds(&m, at(100, 1, VoteKind::Notarize)));
    assert!(voter.holds(&m, at(100, 0, VoteKind::Skip)));
    // The kind decides whether a digest is named.
    assert_eq!(
        voter
            .vote(
                &mut m,
                at(100, 1, VoteKind::Notarize),
                None,
                &mut Disk::default()
            )
            .err(),
        Some(Error::WrongSlot)
    );
    assert_eq!(
        voter
            .vote(
                &mut m,
                at(100, 1, VoteKind::Skip),
                Some(&digest("a")),
                &mut Disk::default()
            )
            .err(),
        Some(Error::WrongSlot)
    );
    // Outside the layout.
    for p in [
        at(99, 0, VoteKind::Skip),
        at(104, 0, VoteKind::Skip),
        at(100, 3, VoteKind::Skip),
    ] {
        assert_eq!(
            voter.vote(&mut m, p, None, &mut Disk::default()).err(),
            Some(Error::WrongSlot)
        );
    }
}

/// Deciding a height erases all of it; a copy taken afterwards forges no
/// vote there, in a view the validator voted in or one it skipped. The
/// handover erases the whole epoch's votes and leaves the slot keys of the
/// same master alone.
#[test]
fn decided_heights_and_the_handover_are_erased() {
    let mut m = master();
    let slot = Tag::round(Slot {
        chain_id: 1,
        epoch: 3,
        round: 100,
        outcome: 0,
    });
    let voter = Voter::new(&m, MEMBER, layout(Winternitz::W32)).unwrap();
    voter
        .vote(
            &mut m,
            at(100, 0, VoteKind::Notarize),
            Some(&digest("x")),
            &mut Disk::default(),
        )
        .unwrap();
    voter.decide(&mut m, 100, &mut Disk::default()).unwrap();
    let thief = Master::import(&m.export()).unwrap();
    for view in 0..3 {
        for kind in [VoteKind::Notarize, VoteKind::Finalize, VoteKind::Skip] {
            assert!(!voter.holds(&thief, at(100, view, kind)));
            assert_eq!(
                voter.forge(&thief, at(100, view, kind), &digest("y")).err(),
                Some(Error::Punctured)
            );
        }
    }
    // A later height is still the validator's to vote at.
    assert!(voter.holds(&thief, at(101, 0, VoteKind::Notarize)));
    assert!(
        voter
            .forge(&thief, at(101, 0, VoteKind::Notarize), &digest("y"))
            .is_ok()
    );
    assert_eq!(
        voter.decide(&mut m, 104, &mut Disk::default()).err(),
        Some(Error::WrongSlot)
    );
    let next = digest("the next roster");
    let h = voter.handover(&mut m, &next, &mut Disk::default()).unwrap();
    assert_eq!(voter.record().verify(&h), Ok(Some(next)));
    let thief = Master::import(&m.export()).unwrap();
    for height in 100..104 {
        assert!(!voter.holds(&thief, at(height, 0, VoteKind::Notarize)));
    }
    assert_eq!(
        voter
            .forge(&thief, Position::HANDOVER, &digest("another roster"))
            .err(),
        Some(Error::Punctured)
    );
    // Slot keys of the same tree are not vote positions.
    assert!(thief.covers(slot));
    assert!(thief.covers(Tag::new(
        Kind::Vote,
        Slot {
            epoch: 4,
            ..slot.slot
        }
    )));
}

/// Two signatures at one position on different digests convict; nothing
/// else does.
#[test]
fn two_uses_of_one_position_are_evidence() {
    let mut m = master();
    let voter = Voter::new(&m, MEMBER, layout(Winternitz::W16)).unwrap();
    let record = voter.record();
    let p = at(102, 1, VoteKind::Notarize);
    // A corrupt validator signs from a copy of its state before it erases.
    let copy = Master::import(&m.export()).unwrap();
    let a = voter
        .vote(&mut m, p, Some(&digest("a")), &mut Disk::default())
        .unwrap();
    let b = voter.forge(&copy, p, &digest("b")).unwrap();
    assert_eq!(DoubleVote(a.clone(), b.clone()).verify(&record), Ok(()));
    assert_eq!(
        DoubleVote(a.clone(), a.clone()).verify(&record),
        Err(Error::NotEquivocation)
    );
    let q = at(102, 2, VoteKind::Notarize);
    let c = voter.forge(&copy, q, &digest("b")).unwrap();
    assert_eq!(
        DoubleVote(a.clone(), c).verify(&record),
        Err(Error::NotEquivocation)
    );
    let s = voter
        .forge(&copy, at(102, 1, VoteKind::Skip), &[0; 32])
        .unwrap();
    assert_eq!(
        DoubleVote(s.clone(), s).verify(&record),
        Err(Error::NotEquivocation)
    );
    // Under another validator's record, no.
    let other = Voter::new(
        &Master::from_secret(Zeroizing::new([13; 32])),
        MEMBER,
        layout(Winternitz::W16),
    )
    .unwrap()
    .record();
    assert!(DoubleVote(a, b).verify(&other).is_err());
}

/// A node killed at any point of a run and restarted from its disk never
/// sends two votes at one position, though the restarted node tries every
/// position again with another digest. A node restored from an older copy
/// of its disk does, and is convicted: that is why the store keeps no
/// older copy.
#[test]
fn a_restart_at_any_point_never_uses_a_position_twice() {
    let plan: Vec<(Position, &str)> = vec![
        (at(100, 0, VoteKind::Notarize), "a"),
        (at(100, 0, VoteKind::Finalize), ""),
        (at(101, 0, VoteKind::Notarize), "b"),
        (at(101, 0, VoteKind::Skip), ""),
        (at(101, 1, VoteKind::Notarize), "c"),
        (Position::HANDOVER, "next"),
    ];
    let fresh = master();
    let voter0 = Voter::new(&fresh, MEMBER, layout(Winternitz::W16)).unwrap();
    let record = voter0.record();
    let tree = voter0.leaves().to_vec();
    let initial = fresh.export().to_vec();
    // The member's master is one record of a store that dies after its k-th
    // write (`pqtr_core::durable`): killed before its first durable write,
    // and right after each, before the vote that write made room for leaves.
    let tried = every_crash_point(|crash| {
        let store = MemStore::<State>::new();
        let mut w = store.clone();
        w.put(State, &initial).unwrap();
        if let Some(k) = crash {
            store.crash_after_writes(k);
        }
        let voter = Voter::from_parts(record, tree.clone()).unwrap();
        let read = |s: &MemStore<State>| Master::import(&s.get(State).unwrap().unwrap()).unwrap();
        let mut m = read(&store);
        let mut sent: Vec<Vote> = Vec::new();
        for (p, d) in &plan {
            let d = (!d.is_empty()).then(|| digest(d));
            match voter.vote(&mut m, *p, d.as_ref(), &mut Record::new(&mut w, State)) {
                Ok(v) if !store.crashed() => sent.push(v),
                // Killed between the durable write and the send.
                Ok(_) => break,
                Err(e) => {
                    assert_eq!(e, Error::NotDurable);
                    break;
                }
            }
        }
        let writes = store.puts() - 1;
        // Restart from the store and try every position again, with other
        // digests.
        store.revive();
        let mut m = read(&store);
        for (p, d) in &plan {
            let d = (!d.is_empty()).then(|| digest(&format!("{d} again")));
            if let Ok(v) = voter.vote(&mut m, *p, d.as_ref(), &mut Record::new(&mut w, State)) {
                sent.push(v);
            }
        }
        for (i, a) in sent.iter().enumerate() {
            assert!(record.verify(a).is_ok());
            for b in &sent[i + 1..] {
                assert_ne!(a.position, b.position, "crash after {crash:?} writes");
            }
        }
        writes
    });
    assert_eq!(tried, plan.len() as u64 + 1);
    // The hazard the rule exists for: a node restored from a copy older
    // than its last vote signs that position again, and is convicted.
    let mut m = Master::import(&initial).unwrap();
    let voter = Voter::from_parts(record, tree).unwrap();
    let p = plan[0].0;
    let first = voter
        .vote(&mut m, p, Some(&digest("a")), &mut Disk::default())
        .unwrap();
    let mut stale = Master::import(&initial).unwrap();
    let second = voter
        .vote(
            &mut stale,
            p,
            Some(&digest("a again")),
            &mut Disk::default(),
        )
        .unwrap();
    assert_eq!(DoubleVote(first, second).verify(&record), Ok(()));
}

#[test]
fn layouts_and_the_master_keep_votes_apart() {
    let m = master();
    let good = layout(Winternitz::W16);
    for bad in [
        Layout { views: 0, ..good },
        Layout {
            views: MAX_VIEWS + 1,
            ..good
        },
        Layout { heights: 0, ..good },
        Layout {
            first: u64::MAX - 2,
            ..good
        },
        Layout {
            heights: 1 << 40,
            ..good
        },
    ] {
        assert_eq!(
            Voter::new(&m, MEMBER, bad).err(),
            Some(Error::InvalidEpoch),
            "{bad:?}"
        );
    }
    assert_eq!(good.count(), Some(4 * 3 * 3 + 1));
    assert_eq!(good.index(Position::HANDOVER), Some(36));
    assert_eq!(good.index(at(103, 2, VoteKind::Skip)), Some(35));
    assert_eq!(good.index(at(100, 0, VoteKind::Handover)), None);
    // A vote position is no slot key: it is neither committed nor released
    // through the schedule.
    let tag = good.tag(at(100, 0, VoteKind::Finalize));
    assert_eq!(tag.kind, Kind::Vote);
    assert_eq!(m.commit(MEMBER, &[tag]).err(), Some(Error::InvalidEpoch));
    assert_eq!(
        m.commit_ticketed(MEMBER, &[], &[(tag, 2)]).err(),
        Some(Error::InvalidEpoch)
    );
    assert!(Ticket::new(tag, 2, 0).is_err());
    // Nor a lane of the resolver.
    let mut resolver = Resolver::new(1, 3);
    let resolution = |kind| Resolution {
        kind,
        outcomes: 2,
        deadline: 200,
        verifier: vec![],
    };
    assert!(resolver.found(5, resolution(Kind::OwnChain)).is_ok());
    assert!(resolver.found(6, resolution(Kind::Vote)).is_err());
    let voter = Voter::new(&m, MEMBER, good).unwrap();
    assert_eq!(
        Voter::from_parts(
            VoteRecord {
                root: [0; 32],
                ..voter.record()
            },
            voter.leaves().to_vec()
        )
        .err(),
        Some(Error::WrongRoot)
    );
}
