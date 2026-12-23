//! The code-indexed binding at the note's parameters: N = 128 members over
//! GF(2^8), k = 32, f = 42, t = 74. A proposer that equivocates searches
//! candidate blocks of its slot for the pair whose hashes' index vectors
//! agree at the most members (the pair search of
//! docs/horizon/01-twin-search.py), shows one block to the victim, and
//! makes the other win; it corrupts f members outside the agreement after
//! it has seen the vectors, and every honest member releases for the
//! winner without knowing of the twin. The victim's ciphertext stays
//! closed. The control runs the same adversary against the slot binding
//! with its refusal rule off, where it opens.
use ef_mempool_a::chain::*;
use ef_mempool_a::slot::*;
use pqtr_core::{
    Hash, sha3_256,
    sig::{self, SigningKey, VerifyKey},
};
use pqtr_sched::{
    Cell, CodeIndex, Error, OneTimeKey, PublishedTicketKey, TicketRelease, agreement,
};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const N: usize = 128;
const F: usize = 42;
const T: usize = 74;
const PTC: usize = 10;
/// Candidate blocks the proposer prepares for its slot.
const Q: u64 = 2048;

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

fn user(n: u8, nonce: u64) -> User {
    let tx = format!("transfer {n}").into_bytes();
    let mut u = User {
        n,
        ticket: TicketTx {
            commitment: sha3_256(&[b"commitment", &tx, &[n]]),
            holder: [0; 32],
            nonce,
        },
        tx,
    };
    u.ticket.holder = u.key().holder();
    u
}

struct World {
    chain: Chain,
    members: Vec<Member>,
    committee: Committee,
    proposer: (VerifyKey, SigningKey),
    bits: u8,
}

fn indexed_world() -> World {
    let code = CodeIndex::for_committee(N).unwrap();
    let members: Vec<Member> = (0..N)
        .map(|i| Member::indexed(i as u32, i, code, 10..11).unwrap())
        .collect();
    let committee = Committee::indexed(&members, code, T).unwrap();
    World {
        chain: Chain::new(),
        members,
        committee,
        proposer: sig::keygen(&[200; 32]),
        bits: code.bits(),
    }
}

fn slot_world() -> World {
    let members: Vec<Member> = (0..N as u32)
        .map(|id| {
            let mut m = Member::new(id, 10..11, 2).unwrap();
            m.refuse_twins = false;
            m
        })
        .collect();
    let committee = Committee::of(&members, 2, T);
    World {
        chain: Chain::new(),
        members,
        committee,
        proposer: sig::keygen(&[200; 32]),
        bits: 2,
    }
}

/// A block the proposer may show the victim: the victim's ticket at index
/// 0 and a filler ticket of the proposer's that it varies.
fn shown_candidate(parent: Hash, victim: &User, q: u64) -> Block {
    Block {
        slot: 10,
        parent,
        proposer: 9,
        tickets: vec![victim.ticket.clone(), user(98, q).ticket],
        seen: None,
        key: KeyPart::None,
    }
}

/// A block the proposer may make win: its own ticket at the victim's
/// index, varied.
fn winner_candidate(parent: Hash, q: u64) -> Block {
    Block {
        slot: 10,
        parent,
        proposer: 9,
        tickets: vec![user(99, q).ticket],
        seen: None,
        key: KeyPart::None,
    }
}

/// The pair search: every (shown, winner) pair of Q candidates each, Q^2
/// pairs, and the one whose index vectors agree at the most members.
fn search(code: &CodeIndex, parent: Hash, victim: &User) -> (u64, u64, usize) {
    let shown: Vec<Vec<u32>> = (0..Q)
        .map(|q| code.vector(&shown_candidate(parent, victim, q).hash()))
        .collect();
    let winners: Vec<Vec<u32>> = (0..Q)
        .map(|q| code.vector(&winner_candidate(parent, q).hash()))
        .collect();
    let mut best = (0, 0, 0);
    for (a, x) in shown.iter().enumerate() {
        for (b, y) in winners.iter().enumerate() {
            let n = agreement(x, y);
            if n > best.2 {
                best = (a as u64, b as u64, n);
            }
        }
    }
    best
}

impl World {
    fn keys(&self, block: &Hash, slot: u64, index: u32) -> Result<Vec<PublishedTicketKey>, Error> {
        self.members
            .iter()
            .enumerate()
            .map(|(i, m)| m.key(slot, self.committee.leaf(block, index, i)))
            .collect()
    }

    fn seal(&self, u: &User, block: Hash, index: u32) -> Cell {
        let access = self
            .committee
            .access(&block, 10, index, &self.keys(&block, 10, index).unwrap())
            .unwrap();
        let ct = access
            .encrypt(&context(&block, index, &u.ticket.id()), &u.tx)
            .unwrap();
        let held = reservation(10, self.bits, index, u.ticket.holder).unwrap();
        Cell::new(held, u.key(), ct).unwrap()
    }

    fn open(
        &self,
        u: &User,
        block: Hash,
        cell: &Cell,
        releases: &[TicketRelease],
    ) -> Result<Vec<u8>, Error> {
        self.committee
            .access(&block, 10, 0, &self.keys(&block, 10, 0)?)?
            .decrypt(
                &context(&block, 0, &u.ticket.id()),
                &cell.ciphertext,
                releases,
            )
    }

    /// Members at `who` decide about `block` with its child `child`
    /// confirmed and every vote "seen" for the tickets in `seen`.
    fn release(
        &mut self,
        who: &[usize],
        block: Hash,
        child: Hash,
        cells: &BTreeMap<u32, Cell>,
    ) -> Vec<TicketRelease> {
        let tickets = self.chain.get(&block).unwrap().tickets.len();
        let votes: Vec<Vec<bool>> = (0..PTC)
            .map(|_| {
                (0..tickets as u32)
                    .map(|j| cells.contains_key(&j))
                    .collect()
            })
            .collect();
        let confirmed: BTreeSet<Hash> = [child].into();
        let mut out = Vec::new();
        for &i in who {
            let view = View {
                chain: &self.chain,
                head: child,
                confirmed: &confirmed,
                ptc_size: PTC,
                votes: &votes,
                cells,
            };
            match self.members[i].act(&view, block).unwrap() {
                Action::Release(r) => out.push(r),
                other => panic!("member {i}: {other:?}"),
            }
        }
        out
    }
}

/// The attack, end to end, for one binding. Returns what opening the
/// victim's ciphertext with every release the adversary holds gives, and
/// the agreement the search found (None for the slot binding).
fn attack(mut w: World, code: Option<CodeIndex>) -> (Result<Vec<u8>, Error>, Option<usize>, World) {
    let g = w.chain.genesis;
    let victim = user(1, 0);
    let search_code = code.unwrap_or(CodeIndex::for_committee(N).unwrap());
    let (qa, qb, found) = search(&search_code, g, &victim);
    let shown = w.chain.add(shown_candidate(g, &victim, qa)).unwrap();
    let winner = w.chain.add(winner_candidate(g, qb)).unwrap();
    // The victim saw `shown` and sealed to it.
    let cell = w.seal(&victim, shown, 0);
    // The winner's child, confirmed; its bitfield sees the attacker's
    // ticket, at the victim's index, whose cell the attacker supplies.
    let attacker_cell = w.seal(&user(99, qb), winner, 0);
    let seen = Seen {
        block: winner,
        bits: vec![true],
    };
    let child = w
        .chain
        .add(Block {
            slot: 11,
            parent: winner,
            proposer: 9,
            tickets: vec![],
            seen: Some(seen),
            key: KeyPart::None,
        })
        .unwrap();
    // The proposer signed both: the equivocation exists, and no member
    // here acts on it.
    for b in [shown, winner] {
        let h = SignedHeader::sign(w.chain.get(&b).unwrap(), &w.proposer.1);
        assert!(h.verify(&w.proposer.0));
    }
    // Adaptive corruption after the vectors are known: f members at which
    // the two blocks do not agree.
    let vs = (search_code.vector(&shown), search_code.vector(&winner));
    let corrupt: Vec<usize> = (0..N).filter(|&i| vs.0[i] != vs.1[i]).take(F).collect();
    let honest: Vec<usize> = (0..N).filter(|i| !corrupt.contains(i)).collect();
    let cells: BTreeMap<u32, Cell> = [(0, attacker_cell)].into();
    let mut releases = w.release(&honest, winner, child, &cells);
    for &i in &corrupt {
        let leaf = w.committee.leaf(&shown, 0, i);
        releases.push(w.members[i].leak(10, &[leaf]).unwrap());
    }
    // Under the code index the honest releases are exactly what B[n+2] of
    // the winner counts, and the corrupt members' leaves for the shown
    // block are not. Under slot keys the two are the same leaf.
    let counted = w
        .committee
        .releasers(&winner, 10, &seen_winner(winner), &releases);
    if code.is_some() {
        assert_eq!(counted.len(), N - F);
        assert!(corrupt.iter().all(|&i| !counted.contains(&(i as u32))));
    } else {
        assert_eq!(counted.len(), N);
    }
    let got = w.open(&victim, shown, &cell, &releases);
    (got, code.map(|_| found), w)
}

fn seen_winner(block: Hash) -> Seen {
    Seen {
        block,
        bits: vec![true],
    }
}

#[test]
fn the_searched_twin_stays_closed_under_the_code_index() {
    let code = CodeIndex::for_committee(N).unwrap();
    let (got, found, w) = attack(indexed_world(), Some(code));
    let found = found.unwrap();
    println!("best agreement among {Q} candidate blocks: {found} of {N}");
    assert!(found <= code.max_agreement());
    assert!(code.closes(F, T));
    assert_eq!(got.err(), Some(Error::NotIncluded));
    // Every honest member erased the slot and wrote the erasure down once;
    // a later corruption of all of them yields no leaf of slot 10.
    for m in &w.members {
        if m.writes() == 1 {
            assert!(!m.holds(10));
            assert!(!m.stolen().covers(lane(10)));
        }
    }
    assert_eq!(w.members.iter().filter(|m| m.writes() == 1).count(), N - F);
}

#[test]
fn the_same_adversary_opens_the_twin_under_slot_keys() {
    let (got, _, _) = attack(slot_world(), None);
    assert_eq!(got, Ok(b"transfer 1".to_vec()));
}

/// A member of the code-indexed binding that restarts after its release
/// cannot release the slot again, for the same block or its twin.
#[test]
fn a_restarted_member_does_not_release_twice() {
    let code = CodeIndex::for_committee(N).unwrap();
    let mut w = indexed_world();
    let g = w.chain.genesis;
    let victim = user(1, 0);
    let a = w.chain.add(shown_candidate(g, &victim, 0)).unwrap();
    let cell = w.seal(&victim, a, 0);
    let seen = Seen {
        block: a,
        bits: vec![true, false],
    };
    let child = w
        .chain
        .add(Block {
            slot: 11,
            parent: a,
            proposer: 9,
            tickets: vec![],
            seen: Some(seen),
            key: KeyPart::None,
        })
        .unwrap();
    let cells: BTreeMap<u32, Cell> = [(0, cell.clone())].into();
    let all: Vec<usize> = (0..N).collect();
    let releases = w.release(&all, a, child, &cells);
    assert_eq!(
        w.open(&victim, a, &cell, &releases),
        Ok(b"transfer 1".to_vec())
    );
    assert_eq!(
        w.committee
            .releasers(&a, 10, &cells_seen(a), &releases)
            .len(),
        N
    );
    // The key part of B[n+2] from the releases.
    let keys = |j| w.keys(&a, 10, j);
    let part = w
        .committee
        .key_part(&w.chain, a, &cells_seen(a), &cells, &keys, &releases[..T])
        .unwrap();
    assert_eq!(
        part,
        KeyPart::Opened {
            block: a,
            transactions: vec![(0, Some(b"transfer 1".to_vec()))]
        }
    );
    let m = &mut w.members[5];
    m.restart();
    assert!(!m.holds(10));
    for leaf in [code.index(&a, 5), 0, 255] {
        assert_eq!(m.leak(10, &[leaf]).err(), Some(Error::Punctured));
    }
}

fn cells_seen(block: Hash) -> Seen {
    Seen {
        block,
        bits: vec![true, false],
    }
}

/// The committee of the binding is in position order, every member of it
/// indexed at its own position; and a block whose bitfield sees nothing
/// still has its slot erased by every member, with nothing released.
#[test]
fn an_indexed_committee_is_in_position_order() {
    let code = CodeIndex::for_committee(32).unwrap();
    let mut members: Vec<Member> = (0..32)
        .map(|i| Member::indexed(i as u32, i, code, 10..11).unwrap())
        .collect();
    assert!(Committee::indexed(&members, code, 24).is_ok());
    members.swap(0, 1);
    assert!(Committee::indexed(&members, code, 24).is_err());
    members.swap(0, 1);
    assert!(Committee::indexed(&members[..31], code, 24).is_err());
    assert!(Member::indexed(40, 32, code, 10..11).is_err());
    let plain: Vec<Member> = (0..32)
        .map(|i| Member::new(i, 10..11, 8).unwrap())
        .collect();
    assert!(Committee::indexed(&plain, code, 24).is_err());

    let mut chain = Chain::new();
    let g = chain.genesis;
    let victim = user(1, 0);
    let b = chain.add(shown_candidate(g, &victim, 0)).unwrap();
    let seen = Seen {
        block: b,
        bits: vec![false, false],
    };
    let child = chain
        .add(Block {
            slot: 11,
            parent: b,
            proposer: 9,
            tickets: vec![],
            seen: Some(seen),
            key: KeyPart::None,
        })
        .unwrap();
    let confirmed: BTreeSet<Hash> = [child].into();
    let votes = vec![vec![false, false]; PTC];
    let cells = BTreeMap::new();
    for m in &mut members {
        let view = View {
            chain: &chain,
            head: child,
            confirmed: &confirmed,
            ptc_size: PTC,
            votes: &votes,
            cells: &cells,
        };
        assert!(matches!(m.act(&view, b).unwrap(), Action::Empty));
        assert!(!m.holds(10));
        assert_eq!(m.writes(), 1);
    }
}
