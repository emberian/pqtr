//! Keys per ticket, fetched when the ticket is made: two blocks of one
//! slot do not share them.
use ef_mempool_a::chain::*;
use ef_mempool_a::ticketbound::*;
use pqtr_core::{Hash, sha3_256, sig::VerifyKey};
use pqtr_sched::{Access, Error, OneTimeKey, Release};
use zeroize::Zeroizing;

const M: u32 = 7;
const T: usize = 5;
const W: u64 = 0;

struct User {
    n: u8,
    ticket: TicketTx,
    tx: Vec<u8>,
}

impl User {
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

fn block(chain: &mut Chain, slot: u64, parent: Hash, tickets: &[&User]) -> Hash {
    chain
        .add(Block {
            slot,
            parent,
            proposer: 9,
            tickets: tickets.iter().map(|u| u.ticket.clone()).collect(),
            seen: None,
            key: KeyPart::None,
        })
        .unwrap()
}

fn roster(members: &[Stamper]) -> Vec<(u32, VerifyKey)> {
    members.iter().map(|m| (m.id, m.verify.clone())).collect()
}

/// The fetch: one stamp per member, before the ticket is submitted.
fn stamps(members: &[Stamper], u: &User) -> Vec<Stamp> {
    members
        .iter()
        .map(|m| m.stamp(W, &u.ticket.id()).unwrap())
        .collect()
}

fn policy(members: &[Stamper], u: &User, stamps: &[Stamp]) -> Access {
    access(T, &u.ticket.id(), &roster(members), stamps).unwrap()
}

fn seal(members: &[Stamper], u: &User, stamps: &[Stamp], block: Hash, index: u32) -> Etx {
    let ct = policy(members, u, stamps)
        .encrypt(&context(&block, index, &u.ticket.id()), &u.tx)
        .unwrap();
    Etx::new(block, index, &u.ticket, u.key(), ct)
}

fn open(
    members: &[Stamper],
    u: &User,
    stamps: &[Stamp],
    etx: &Etx,
    releases: &[Release],
) -> Result<Vec<u8>, Error> {
    policy(members, u, stamps).decrypt(
        &context(&etx.block, etx.index, &u.ticket.id()),
        &etx.ciphertext,
        releases,
    )
}

#[test]
fn the_winning_twin_does_not_open_the_ticket_of_the_losing_one() {
    let mut members: Vec<Stamper> = (0..M).map(|id| Stamper::new(id, 0..2).unwrap()).collect();
    let (victim, attacker) = (user(1), user(66));
    let (sv, sx) = (stamps(&members, &victim), stamps(&members, &attacker));
    let mut chain = Chain::new();
    let g = chain.genesis;
    // One proposer, two blocks for slot 10. The second also lists the
    // victim's ticket, at index 1.
    let b10 = block(&mut chain, 10, g, &[&victim]);
    let x10 = block(&mut chain, 10, g, &[&attacker, &victim]);
    let etx = seal(&members, &victim, &sv, b10, 0);
    let etx2 = seal(&members, &attacker, &sx, x10, 0);
    assert!(etx.valid(&chain) && etx2.valid(&chain));

    // The second block wins. Only the attacker's ticket can be seen in it:
    // the victim's encrypted transaction names the first block, and nobody
    // else holds the victim's spending key.
    for index in [0, 1] {
        let replay = Etx {
            block: x10,
            index,
            ..etx.clone()
        };
        assert!(!replay.valid(&chain));
    }
    let releases: Vec<Release> = members
        .iter()
        .map(|m| m.release(W, &attacker.ticket.id()).unwrap())
        .collect();
    assert_eq!(
        open(&members, &attacker, &sx, &etx2, &releases[2..]),
        Ok(attacker.tx.clone())
    );
    assert_eq!(
        open(&members, &attacker, &sx, &etx2, &releases[3..]),
        Err(Error::InsufficientReleases)
    );
    // Every member released for the winning block, and the victim's
    // ciphertext is as sealed as before. No member had to notice the twin.
    assert!(open(&members, &victim, &sv, &etx, &releases).is_err());

    // The window closes. The victim's key can be derived from nothing a
    // member holds; the next window is untouched.
    for m in &mut members {
        m.close(W);
    }
    for m in &members {
        assert_eq!(
            m.release(W, &victim.ticket.id()).err(),
            Some(Error::Punctured)
        );
        assert!(!m.stolen().covers(window(W)));
        assert!(m.stamp(1, &victim.ticket.id()).is_ok());
    }
}

#[test]
fn a_stamp_is_checked_and_a_losing_release_names_its_member() {
    let members: Vec<Stamper> = (0..M).map(|id| Stamper::new(id, 0..1).unwrap()).collect();
    let (victim, other) = (user(1), user(2));
    let sv = stamps(&members, &victim);
    let who = roster(&members);
    // A stamp for another ticket, a stamp under another member's name, a
    // stamp with another signature and a stamp with a changed key are each
    // refused before anything is sealed.
    let mut wrong = sv.clone();
    wrong[2] = members[2].stamp(W, &other.ticket.id()).unwrap();
    assert_eq!(
        access(T, &victim.ticket.id(), &who, &wrong).err(),
        Some(Error::BadSignature)
    );
    let mut wrong = sv.clone();
    wrong[2] = members[3].stamp(W, &victim.ticket.id()).unwrap();
    assert_eq!(
        access(T, &victim.ticket.id(), &who, &wrong).err(),
        Some(Error::BadSignature)
    );
    let mut wrong = sv.clone();
    wrong[2].signature = sv[3].signature.clone();
    assert_eq!(
        access(T, &victim.ticket.id(), &who, &wrong).err(),
        Some(Error::BadSignature)
    );
    let mut wrong = sv.clone();
    wrong[2].key.key = sv[3].key.key;
    assert!(access(T, &victim.ticket.id(), &who, &wrong).is_err());

    // Member 4 publishes the seed of a ticket that was never seen. The
    // stamp it signed names it.
    let evidence = LosingRelease {
        stamp: sv[4].clone(),
        release: members[4].release(W, &victim.ticket.id()).unwrap(),
    };
    assert_eq!(evidence.verify(4, &members[4].verify, false), Ok(()));
    assert_eq!(
        evidence.verify(4, &members[4].verify, true),
        Err(Error::NotExcluded)
    );
    assert!(evidence.verify(5, &members[5].verify, false).is_err());
    // One member's seed is one share of five.
    let mut chain = Chain::new();
    let g = chain.genesis;
    let b10 = block(&mut chain, 10, g, &[&victim]);
    let etx = seal(&members, &victim, &sv, b10, 0);
    assert_eq!(
        open(
            &members,
            &victim,
            &sv,
            &etx,
            std::slice::from_ref(&evidence.release)
        ),
        Err(Error::InsufficientReleases)
    );
}
