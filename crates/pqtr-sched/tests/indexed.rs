//! Code-indexed slot lanes at real size: N = 128 members over GF(2^8),
//! k = 32, f = 42. A proposer that can pick both identities of a slot
//! freely (stronger than one that must find them as block hashes) makes
//! them agree at exactly k − 1 = 31 members of its choice; the adversary
//! corrupts 42 members outside those, after it has seen both vectors, and
//! every honest member releases for the twin. At t = f + k = 74 the victim's
//! ciphertext stays closed; at t = 73 the same attack opens it, so the
//! boundary of `CodeIndex::closes` is where the code puts it.
use pqtr_core::Hash;
use pqtr_sched::*;
use zeroize::Zeroizing;

const N: usize = 128;
const F: usize = 42;

fn lane(slot: u64) -> Tag {
    Tag::round(Slot {
        chain_id: 1,
        epoch: 0,
        round: slot,
        outcome: 0,
    })
}

struct Member {
    master: Master,
    epoch: Epoch,
}

fn committee(n: usize, bits: u8) -> Vec<Member> {
    (0..n)
        .map(|i| {
            let mut secret = Zeroizing::new([0u8; 32]);
            secret[..8].copy_from_slice(&(i as u64).to_le_bytes());
            secret[31] = bits;
            let master = Master::from_secret(secret);
            let epoch = master
                .commit_ticketed(i as u32, &[], &[(lane(10), bits), (lane(11), bits)])
                .unwrap();
            Member { master, epoch }
        })
        .collect()
}

fn keys(
    ms: &[Member],
    code: &CodeIndex,
    id: &Hash,
    slot: u64,
) -> Vec<(Commitment, PublishedTicketKey)> {
    ms.iter()
        .enumerate()
        .map(|(i, m)| {
            let t = Ticket::new(lane(slot), code.bits(), code.index(id, i)).unwrap();
            (m.epoch.commitment(), m.epoch.publish_ticket(t).unwrap())
        })
        .collect()
}

/// Records every persisted state, the last one being what a restart reads.
#[derive(Default)]
struct Disk(Vec<Vec<u8>>);

impl Durable for Disk {
    fn persist(&mut self, state: &[u8]) -> std::io::Result<()> {
        self.0.push(state.to_vec());
        Ok(())
    }
}

/// A disk that fails every write.
struct Broken;

impl Durable for Broken {
    fn persist(&mut self, _: &[u8]) -> std::io::Result<()> {
        Err(std::io::Error::other("the disk fails"))
    }
}

/// The polynomial with roots at `at` and leading coefficient 1, as a
/// message of k symbols over GF(2^8), the field's own multiplication
/// recomputed here (x^8 + x^4 + x^3 + x^2 + 1).
fn vanishing(at: &[u16], k: usize) -> Vec<u16> {
    fn mul(mut a: u16, mut b: u16) -> u16 {
        let mut r = 0;
        while b != 0 {
            if b & 1 == 1 {
                r ^= a;
            }
            b >>= 1;
            a <<= 1;
            if a & 0x100 != 0 {
                a ^= 0x11d;
            }
        }
        r
    }
    let mut p = vec![1u16];
    for &r in at {
        let mut next = vec![0u16; p.len() + 1];
        for (d, &c) in p.iter().enumerate() {
            next[d + 1] ^= c;
            next[d] ^= mul(c, r);
        }
        p = next;
    }
    p.resize(k, 0);
    p
}

/// The victim's identity, a twin that agrees with it at exactly the
/// positions `at`, and the corrupt set: F members outside `at`.
fn twin_pair(code: &CodeIndex, at: &[u16]) -> (Hash, Hash, Vec<usize>) {
    let victim = pqtr_core::keccak(&[b"block of slot 10, shown to the victim"]);
    let d = vanishing(at, code.k());
    let msg: Vec<u16> = code
        .message(&victim)
        .iter()
        .zip(&d)
        .map(|(a, b)| a ^ b)
        .collect();
    let twin = code.identity(&msg).unwrap();
    let corrupt: Vec<usize> = (0..N)
        .filter(|i| !at.contains(&(*i as u16)))
        .take(F)
        .collect();
    (victim, twin, corrupt)
}

#[test]
fn the_twin_stays_closed_from_f_plus_k_and_opens_below() {
    let code = CodeIndex::for_committee(N).unwrap();
    assert_eq!((code.bits(), code.k()), (8, 32));
    let at: Vec<u16> = (0..code.max_agreement() as u16)
        .map(|i| 4 * i + 2)
        .collect();
    let (victim, twin, corrupt) = twin_pair(&code, &at);
    assert_eq!(agreement(&code.vector(&victim), &code.vector(&twin)), 31);
    for (t, opens) in [(F + code.k(), false), (F + code.k() - 1, true)] {
        let mut ms = committee(N, 8);
        let access =
            Access::indexed_threshold(lane(10), &code, &victim, t, &keys(&ms, &code, &victim, 10))
                .unwrap();
        let ct = access
            .encrypt(b"block 10", b"the victim's transaction")
            .unwrap();
        assert_eq!(
            sealed_to(&ct).unwrap(),
            vec![RosterName::Indexed {
                tag: lane(10),
                bits: 8,
                id: victim
            }]
        );
        // The corrupt members publish whatever their state derives: their
        // leaf for the victim's block.
        let mut releases: Vec<TicketRelease> = corrupt
            .iter()
            .map(|&i| {
                let m = &ms[i];
                m.master
                    .ticket_release(&m.epoch, lane(10), &[code.index(&victim, i)])
                    .unwrap()
            })
            .collect();
        // Every honest member releases for the twin, which won the slot.
        for (i, m) in ms.iter_mut().enumerate() {
            if corrupt.contains(&i) {
                continue;
            }
            let mut disk = Disk::default();
            let r = m
                .master
                .release_indexed(&m.epoch, lane(10), &code, &twin, i, &mut disk)
                .unwrap();
            assert_eq!(disk.0.len(), 1);
            assert_eq!(r.tickets(), vec![code.index(&twin, i)]);
            releases.push(r);
        }
        let got = access.decrypt(b"block 10", &ct, &releases);
        if opens {
            assert_eq!(got, Ok(b"the victim's transaction".to_vec()), "t = {t}");
        } else {
            // 73 of the releases are keys of the victim's roster; the
            // opener reports the first one that is not (an honest leaf for
            // the twin at a member where the two differ).
            assert_eq!(got, Err(Error::NotIncluded), "t = {t}");
        }
        // And nothing is left to corrupt later: an honest member's state,
        // copied now, derives no leaf of the slot, and a second release is
        // refused.
        for (i, m) in ms
            .iter_mut()
            .enumerate()
            .filter(|(i, _)| !corrupt.contains(i))
        {
            let stolen = Master::import(&m.master.export()).unwrap();
            for y in [code.index(&victim, i), code.index(&twin, i), 0, 255] {
                assert_eq!(
                    stolen.ticket_release(&m.epoch, lane(10), &[y]).err(),
                    Some(Error::Punctured)
                );
            }
            assert_eq!(
                m.master
                    .release_indexed(&m.epoch, lane(10), &code, &victim, i, &mut Disk::default())
                    .err(),
                Some(Error::Punctured)
            );
            // The next slot is untouched.
            assert!(m.master.covers(lane(11)));
        }
    }
}

/// A release leaves only after the erased state is persisted; restarting
/// from what was persisted cannot release the slot again.
#[test]
fn a_release_leaves_only_after_its_erasure_is_durable() {
    let code = CodeIndex::new(8, 32).unwrap();
    let mut ms = committee(32, 8);
    let id = [5u8; 32];
    let m = &mut ms[3];
    let before = m.master.export();
    assert_eq!(
        m.master
            .release_indexed(&m.epoch, lane(10), &code, &id, 3, &mut Broken)
            .err(),
        Some(Error::NotDurable)
    );
    // Nothing went out, so a node that restarts from its last durable
    // state (from before the call) has used nothing and may release once.
    let mut restarted = Master::import(&before).unwrap();
    let mut disk = Disk::default();
    let r = restarted
        .release_indexed(&m.epoch, lane(10), &code, &id, 3, &mut disk)
        .unwrap();
    assert_eq!(r.tickets(), vec![code.index(&id, 3)]);
    // Killed between the durable write and the send: the release is lost,
    // and the node restored from the disk cannot make it again, for this
    // identity or any other.
    drop(r);
    let mut again = Master::import(disk.0.last().unwrap()).unwrap();
    for other in [id, [6u8; 32]] {
        assert_eq!(
            again
                .release_indexed(&m.epoch, lane(10), &code, &other, 3, &mut Disk::default())
                .err(),
            Some(Error::Punctured)
        );
    }
    // The wrong field, or a position outside the committee, is refused
    // before anything is derived.
    let wide = CodeIndex::new(9, 32).unwrap();
    assert_eq!(
        m.master
            .release_indexed(&m.epoch, lane(11), &wide, &id, 3, &mut Disk::default())
            .err(),
        Some(Error::WrongSlot)
    );
    assert_eq!(
        m.master
            .release_indexed(&m.epoch, lane(11), &code, &id, 32, &mut Disk::default())
            .err(),
        Some(Error::WrongSlot)
    );
    assert!(m.master.covers(lane(11)));
}

/// Two leaves of one indexed slot from one member convict it, and nothing
/// an honest member publishes does.
#[test]
fn two_leaves_of_one_slot_are_evidence() {
    let code = CodeIndex::new(8, 32).unwrap();
    let mut ms = committee(32, 8);
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let i = (0..32)
        .find(|&i| code.index(&a, i) != code.index(&b, i))
        .unwrap();
    let c = ms[i].epoch.commitment();
    let m = &ms[i];
    let leak = |id: &Hash| {
        m.master
            .ticket_release(&m.epoch, lane(10), &[code.index(id, i)])
            .unwrap()
            .opening(code.index(id, i))
            .unwrap()
    };
    let proof = IndexedEquivocation(leak(&a), leak(&b));
    assert_eq!(proof.verify(&c, lane(10)), Ok(()));
    assert_eq!(
        IndexedEquivocation::decode(&proof.encode().unwrap()).unwrap(),
        proof
    );
    // Against another member's record, another lane, or one leaf twice: no.
    assert!(
        proof
            .verify(&ms[(i + 1) % 32].epoch.commitment(), lane(10))
            .is_err()
    );
    assert!(proof.verify(&c, lane(11)).is_err());
    let same = IndexedEquivocation(leak(&a), leak(&a));
    assert_eq!(same.verify(&c, lane(10)), Err(Error::NotEquivocation));
    // An honest member's one release yields one opening and nothing more.
    let m = &mut ms[i];
    let r = m
        .master
        .release_indexed(&m.epoch, lane(10), &code, &a, i, &mut Disk::default())
        .unwrap();
    let mine = r.opening(code.index(&a, i)).unwrap();
    assert_eq!(r.opening(code.index(&b, i)).err(), Some(Error::NotIncluded));
    assert_eq!(
        IndexedEquivocation(mine.clone(), mine).verify(&c, lane(10)),
        Err(Error::NotEquivocation)
    );
}

/// The roster checks each member's key against the ticket the index
/// assigns to its position, and refuses a committee of the wrong size.
#[test]
fn an_indexed_roster_takes_each_members_own_leaf() {
    let code = CodeIndex::new(8, 32).unwrap();
    let ms = committee(32, 8);
    let id = [9u8; 32];
    let good = keys(&ms, &code, &id, 10);
    assert!(Roster::indexed(lane(10), &code, &id, &good).is_ok());
    // A key for another identity's leaf at a position where the two differ.
    let other = keys(&ms, &code, &[8u8; 32], 10);
    let i = (0..32)
        .find(|&i| code.index(&id, i) != code.index(&[8u8; 32], i))
        .unwrap();
    let mut bad = good.clone();
    bad[i] = other[i].clone();
    assert!(Roster::indexed(lane(10), &code, &id, &bad).is_err());
    // Two members' keys swapped.
    let mut swapped = good.clone();
    swapped.swap(0, 1);
    assert!(Roster::indexed(lane(10), &code, &id, &swapped).is_err());
    assert!(Roster::indexed(lane(10), &code, &id, &good[..31]).is_err());
    let bigger = CodeIndex::new(8, 33).unwrap();
    assert!(Roster::indexed(lane(10), &bigger, &id, &good).is_err());
    // The name is in the header: a ciphertext for one identity is not
    // opened as one for another, even by releases that are valid for it.
    let access = Access::indexed_threshold(lane(10), &code, &id, 32, &good).unwrap();
    let other_access = Access::indexed_threshold(lane(10), &code, &[8u8; 32], 32, &other).unwrap();
    let ct = access.encrypt(b"ctx", b"x").unwrap();
    let releases: Vec<TicketRelease> = ms
        .iter()
        .enumerate()
        .map(|(i, m)| {
            m.master
                .ticket_release(&m.epoch, lane(10), &[code.index(&[8u8; 32], i)])
                .unwrap()
        })
        .collect();
    assert_eq!(
        other_access.decrypt(b"ctx", &ct, &releases).err(),
        Some(Error::WrongSlot)
    );
}

/// A cell (a reserved ticket's encrypted transaction, signed by its
/// holder) may be sealed to the code-indexed keys of its ticket's own lane
/// and ticket space, and to nothing else of that lane.
#[test]
fn a_cell_names_the_indexed_keys_of_its_lane() {
    let code = CodeIndex::new(8, 32).unwrap();
    let ms = committee(32, 8);
    let id = [3u8; 32];
    let access =
        Access::indexed_threshold(lane(10), &code, &id, 20, &keys(&ms, &code, &id, 10)).unwrap();
    let ct = access.encrypt(b"ctx", b"tx").unwrap();
    let cell = |bits: u8, tag: Tag| {
        let key = OneTimeKey::from_seed(Zeroizing::new([bits; 32]));
        let reservation = Reservation {
            ticket: Ticket::new(tag, bits, 1).unwrap(),
            holder: key.holder(),
        };
        Cell::new(reservation, key, ct.clone())
    };
    assert!(cell(8, lane(10)).is_ok());
    // A ticket of another space of the lane, or of a lane the ciphertext
    // does not name.
    assert_eq!(cell(4, lane(10)).err(), Some(Error::WrongSlot));
    assert_eq!(cell(8, lane(11)).err(), Some(Error::WrongSlot));
}
