//! Private key delivery, public symmetric wraps: the lifecycle, twins,
//! unseen tickets, missing deliveries, bad deliveries and evidence.
use ef_mempool_a::chain::{Block, Bound, Chain, KeyPart, Seen, TicketTx, bounds, context};
use ef_mempool_a::private::*;
use ef_mempool_a::slot::{Committee, Member, Reason, Refusal, View, sealed_lane};
use pqtr_core::{Hash, sha3_256};
use pqtr_sched::{Error as SchedError, OneTimeKey, Ticket};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const BITS: u8 = 2;
const N: usize = 7;
const T: usize = 5;
const PTC: usize = 10;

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

/// What a sender broadcasts, and what it sends each member.
struct Sent {
    etx: Etx,
    label: Hash,
    deliveries: Vec<Delivery>,
}

struct World {
    chain: Chain,
    keepers: Vec<Keeper>,
    panel: Panel,
}

type Paths = BTreeMap<u32, Vec<Hash>>;

/// Member ids are not committee positions.
fn id(position: usize) -> u32 {
    100 + position as u32
}

fn world(hold: usize) -> World {
    let members: Vec<Member> = (0..N)
        .map(|i| Member::sealed(id(i), 8..15, BITS).unwrap())
        .collect();
    let committee = Committee::of(&members, BITS, T);
    World {
        chain: Chain::new(),
        keepers: members
            .into_iter()
            .enumerate()
            .map(|(i, m)| Keeper::new(m, i))
            .collect(),
        panel: Panel { committee, hold },
    }
}

impl World {
    fn block(&mut self, slot: u64, parent: Hash, tickets: &[&User]) -> Hash {
        self.chain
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

    /// B[n+1] for `block` with the given bitfield.
    fn child(&mut self, slot: u64, block: Hash, bits: &[bool]) -> Hash {
        self.chain
            .add(Block {
                slot,
                parent: block,
                proposer: 9,
                tickets: vec![],
                seen: Some(Seen {
                    block,
                    bits: bits.to_vec(),
                }),
                key: KeyPart::None,
            })
            .unwrap()
    }

    /// A sender's part once its ticket is in `block`: fetch every member's
    /// committed key for (slot, index), check it against the member's
    /// record, seal under the context, and sign with the ticket's key.
    fn seal(&self, u: &User, block: Hash, index: u32) -> Sent {
        let slot = self.chain.get(&block).unwrap().slot;
        let ticket = Ticket::new(sealed_lane(slot), BITS, index).unwrap();
        let keys: Vec<[u8; 1184]> = self
            .keepers
            .iter()
            .zip(&self.panel.committee.records)
            .map(|(k, (record, _))| {
                let published = k.member.key(slot, index).unwrap();
                published.verify(record, ticket).unwrap();
                published.key
            })
            .collect();
        let label = context(&block, index, &u.ticket.id());
        let sealed = seal(&label, T, &keys, &u.tx).unwrap();
        let etx = Etx::new(block, index, u.key(), sealed.public).unwrap();
        let warrant = etx.warrant().unwrap();
        let deliveries = sealed
            .parts
            .into_iter()
            .map(|part| Delivery {
                warrant: warrant.clone(),
                part,
            })
            .collect();
        Sent {
            etx,
            label,
            deliveries,
        }
    }

    fn deliver(&mut self, sent: &Sent, to: std::ops::Range<usize>) {
        for i in to {
            assert_eq!(
                self.keepers[i].accept(&self.chain, &self.panel, &sent.deliveries[i]),
                Ok(())
            );
        }
    }

    fn holdings(&self, block: Hash) -> Vec<Holding> {
        self.keepers
            .iter()
            .map(|k| k.holding(&self.chain, block).unwrap())
            .collect()
    }

    /// The members in `who` decide about `block` with the same view.
    fn act(
        &mut self,
        who: std::ops::Range<usize>,
        head: Hash,
        confirmed: &[Hash],
        votes: &[Vec<bool>],
        holdings: &[Holding],
        block: Hash,
    ) -> (Vec<Response>, Vec<Refusal>, Vec<Paths>) {
        let confirmed: BTreeSet<Hash> = confirmed.iter().copied().collect();
        let cells = BTreeMap::new();
        let (mut responses, mut refusals, mut all_paths) = (Vec::new(), Vec::new(), Vec::new());
        for k in &mut self.keepers[who] {
            let view = View {
                chain: &self.chain,
                head,
                confirmed: &confirmed,
                ptc_size: PTC,
                votes,
                cells: &cells,
            };
            match k.act(&view, &self.panel, holdings, block).unwrap() {
                Action::Respond { response, paths } => {
                    responses.push(response);
                    all_paths.push(paths);
                }
                Action::Refuse(r) => refusals.push(r),
                Action::Wait | Action::Empty => {}
            }
        }
        (responses, refusals, all_paths)
    }

    fn open(&self, sent: &Sent, keys: &[(usize, Key)]) -> Result<Vec<u8>, Error> {
        open(&sent.etx.ciphertext, &sent.label, T, N, keys).map(|o| o.plaintext)
    }
}

/// The votes of the timeliness committee for `block`: voter v votes "seen"
/// for a ticket if an encrypted transaction that is valid for it under
/// this block reached it. `reach[j]` is the number of voters the j-th one
/// reached.
fn votes(chain: &Chain, block: Hash, etxs: &[&Sent], reach: &[usize]) -> Vec<Vec<bool>> {
    let tickets = chain.get(&block).unwrap().tickets.len();
    (0..PTC)
        .map(|v| {
            (0..tickets)
                .map(|j| {
                    etxs.iter().zip(reach).any(|(e, &r)| {
                        e.etx.block == block
                            && e.etx.index as usize == j
                            && e.etx.valid(chain, T, N).is_ok()
                            && v < r
                    })
                })
                .collect()
        })
        .collect()
}

/// The first ticket of a slot's lane.
fn first(slot: u64) -> Ticket {
    Ticket::new(sealed_lane(slot), BITS, 0).unwrap()
}

fn erased(k: &Keeper, slot: u64) -> bool {
    let (master, keys) = k.stolen();
    keys.is_empty()
        && k.state() == 0
        && master.sealed_seed(k.member.schedule(), first(slot)).err() == Some(SchedError::Punctured)
}

#[test]
fn seen_tickets_open_with_t_of_n_and_the_block_carries_one_key() {
    let mut w = world(T);
    let (a, b, c) = (user(1), user(2), user(3));
    let g = w.chain.genesis;
    let b10 = w.block(10, g, &[&a, &b, &c]);
    let sent = [w.seal(&a, b10, 0), w.seal(&b, b10, 1), w.seal(&c, b10, 2)];
    for s in &sent {
        // 32 bytes per member, a header and a body.
        assert_eq!(s.etx.ciphertext.len(), HEAD + WRAP * N + 48 + 10);
        w.deliver(s, 0..N);
    }
    // A member's state: per ticket a label, a key and a path of 3 hashes.
    assert!(w.keepers.iter().all(|k| k.state() == 3 * (64 + 32 * 3)));
    let refs: Vec<&Sent> = sent.iter().collect();
    let v = votes(&w.chain, b10, &refs, &[PTC, PTC, PTC]);
    let held = w.holdings(b10);
    assert_eq!(w.panel.holders(&b10, 3, &held), vec![N; 3]);
    let b11 = w.child(11, b10, &[true, true, true]);

    // Before a member holds B[n+1] as confirmed it refuses and keeps its
    // keys.
    let (none, refusals, _) = w.act(0..N, b11, &[], &v, &held, b10);
    assert!(none.is_empty());
    assert_eq!(refusals.len(), N);
    assert!(refusals.iter().all(|r| r.reason == Reason::NotConfirmed));
    assert!(w.keepers.iter().all(|k| k.holds(&sent[0].label)));

    let (responses, refusals, paths) = w.act(0..N, b11, &[b11], &v, &held, b10);
    assert!(refusals.is_empty());
    assert_eq!(responses.len(), N);
    assert!(responses.iter().all(|r| w.panel.response_valid(r)));
    for (j, (s, u)) in sent.iter().zip([&a, &b, &c]).enumerate() {
        let j = j as u32;
        // Any t keys open; t − 1 do not.
        let keys = w.panel.keys(&b10, j, &responses[2..]);
        assert_eq!(keys.len(), T);
        let opened = open(&s.etx.ciphertext, &s.label, T, N, &keys).unwrap();
        assert_eq!(opened.plaintext, u.tx);
        let other = w.panel.keys(&b10, j, &responses[..T]);
        assert_eq!(w.open(s, &other), Ok(u.tx.clone()));
        assert_eq!(
            w.open(s, &w.panel.keys(&b10, j, &responses[3..])),
            Err(Error::Insufficient)
        );
        // The block carries K. A validator checks it with hashes alone,
        // without any member's key or release.
        let part = Outcome::Key(opened.key);
        assert_eq!(
            w.panel.settle(&w.chain, &s.etx, &part),
            Ok(Some(u.tx.clone()))
        );
        let mut wrong = opened.key;
        wrong[0] ^= 1;
        assert_eq!(
            w.panel.settle(&w.chain, &s.etx, &Outcome::Key(wrong)),
            Err(Error::Inconsistent)
        );
        // A ciphertext that opens cannot be passed off as badly made.
        let proved: Vec<Proved> = keys
            .iter()
            .map(|(i, k)| (*i, *k, paths[*i][&j].clone()))
            .collect();
        assert_eq!(
            w.panel.settle(&w.chain, &s.etx, &Outcome::Bad(proved)),
            Err(Error::NotExcluded)
        );
        // Nor on keys that no path proves: a proposer that has read the
        // transaction cannot drop it this way.
        let junk: Vec<Proved> = (0..T)
            .map(|i| (i, [i as u8; 32], vec![[0; 32]; 3]))
            .collect();
        assert_eq!(
            w.panel.settle(&w.chain, &s.etx, &Outcome::Bad(junk)),
            Err(Error::Insufficient)
        );
    }
    // The key of one ticket is not the key of another.
    let k0 = open(
        &sent[0].etx.ciphertext,
        &sent[0].label,
        T,
        N,
        &w.panel.keys(&b10, 0, &responses),
    )
    .unwrap()
    .key;
    assert!(
        w.panel
            .settle(&w.chain, &sent[1].etx, &Outcome::Key(k0))
            .is_err()
    );

    // Each member acted once. It holds no key and no lane of the slot, it
    // cannot answer again, and it cannot take the deliveries again.
    let cells = BTreeMap::new();
    let confirmed: BTreeSet<Hash> = [b11].into();
    for (i, k) in w.keepers.iter_mut().enumerate() {
        assert!(erased(k, 10));
        let view = View {
            chain: &w.chain,
            head: b11,
            confirmed: &confirmed,
            ptc_size: PTC,
            votes: &v,
            cells: &cells,
        };
        assert_eq!(
            k.act(&view, &w.panel, &held, b10).err(),
            Some(Error::Erased)
        );
        assert_eq!(
            k.accept(&w.chain, &w.panel, &sent[0].deliveries[i]),
            Err(Error::Erased)
        );
        // Later slots are untouched.
        assert!(k.member.holds(11) && !k.member.holds(10));
    }
}

#[test]
fn the_block_that_wins_a_slot_does_not_open_its_twin() {
    let mut w = world(T);
    let (victim, attacker, second) = (user(1), user(66), user(67));
    let g = w.chain.genesis;
    // One proposer, two blocks for slot 10. Both tickets at index 0 are
    // sealed with the help of the same committed ML-KEM keys.
    let b10 = w.block(10, g, &[&victim]);
    let x10 = w.block(10, g, &[&attacker, &second]);
    let sv = w.seal(&victim, b10, 0);
    let sx = w.seal(&attacker, x10, 0);
    w.deliver(&sv, 0..N);
    w.deliver(&sx, 0..N);

    // The victim's encrypted transaction is none for the other block.
    assert!(sv.etx.valid(&w.chain, T, N).is_ok());
    for index in [0, 1] {
        let replay = Etx {
            block: x10,
            index,
            ..sv.etx.clone()
        };
        assert!(replay.valid(&w.chain, T, N).is_err());
    }
    // Whoever listened on the victim's links holds its deliveries. Replayed
    // under the signed header of a ticket of the attacker's own in the
    // other block, the victim's ML-KEM ciphertext and masked key give each
    // member a key that the attacker's root does not hold. Nothing is
    // stored.
    let s2 = w.seal(&second, x10, 1);
    for i in 0..N {
        let mut graft = s2.deliveries[i].clone();
        graft.part.kem = sv.deliveries[i].part.kem.clone();
        graft.part.masked = sv.deliveries[i].part.masked;
        assert_eq!(
            w.keepers[i].accept(&w.chain, &w.panel, &graft),
            Err(Error::Key)
        );
        // The victim's delivery under the attacker's header, path and all.
        let whole = Delivery {
            warrant: s2.deliveries[i].warrant.clone(),
            part: sv.deliveries[i].part.clone(),
        };
        assert_eq!(
            w.keepers[i].accept(&w.chain, &w.panel, &whole),
            Err(Error::Key)
        );
        assert!(!w.keepers[i].holds(&s2.label));
    }

    // Until the members erase, the claim rests on their silence: the keys
    // of t members, taken now, open the victim's ticket.
    let early: Vec<(usize, Key)> = w.keepers[..T]
        .iter()
        .map(|k| (k.position, k.leak(&w.chain, b10, &[0])[0].1))
        .collect();
    assert_eq!(w.open(&sv, &early), Ok(victim.tx.clone()));
    assert_eq!(w.open(&sv, &early[1..]), Err(Error::Insufficient));

    // The second block wins and its ticket 0 is seen.
    let v = votes(&w.chain, x10, &[&sx], &[PTC]);
    let held = w.holdings(x10);
    let x11 = w.child(11, x10, &[true, false]);
    // Asked about the block that lost, a member refuses and keeps its keys.
    let (none, refusals, _) = w.act(0..N, x11, &[x11], &[], &[], b10);
    assert!(none.is_empty());
    assert!(refusals.iter().all(|r| r.reason == Reason::NotCanonical));
    assert_eq!(refusals.len(), N);
    assert!(w.keepers.iter().all(|k| k.holds(&sv.label)));

    let (responses, _, paths) = w.act(0..N, x11, &[x11], &v, &held, x10);
    assert_eq!(responses.len(), N);
    let keys = w.panel.keys(&x10, 0, &responses);
    assert_eq!(w.open(&sx, &keys), Ok(attacker.tx.clone()));
    // Every member answered for the block that won. Its keys are no keys
    // of the victim's ciphertext, with or without paths.
    assert_eq!(w.open(&sv, &keys), Err(Error::Inconsistent));
    let proved: Vec<Proved> = keys
        .iter()
        .map(|(i, k)| (*i, *k, paths[*i][&0].clone()))
        .collect();
    assert_eq!(
        open_proved(&sx.etx.ciphertext, &sx.label, T, N, &proved)
            .unwrap()
            .plaintext,
        attacker.tx
    );
    assert_eq!(
        open_proved(&sv.etx.ciphertext, &sv.label, T, N, &proved).err(),
        Some(Error::Insufficient)
    );
    // No member had to notice the twin. Each erased the victim's key with
    // the slot, and the lane that could decapsulate its delivery again.
    for (i, k) in w.keepers.iter_mut().enumerate() {
        assert!(!k.holds(&sv.label));
        assert!(erased(k, 10));
        assert_eq!(
            k.accept(&w.chain, &w.panel, &sv.deliveries[i]),
            Err(Error::Erased)
        );
    }
}

#[test]
fn a_ticket_that_was_not_seen_is_never_answered() {
    let mut w = world(T);
    let (a, b, c) = (user(1), user(2), user(3));
    let g = w.chain.genesis;
    let b10 = w.block(10, g, &[&a, &b, &c]);
    let sent = [w.seal(&a, b10, 0), w.seal(&b, b10, 1), w.seal(&c, b10, 2)];
    for s in &sent {
        w.deliver(s, 0..N);
    }
    let refs: Vec<&Sent> = sent.iter().collect();
    // b's encrypted transaction reached 3 of 10 voters, c's reached 6.
    let v = votes(&w.chain, b10, &refs, &[PTC, 3, 6]);
    assert_eq!(
        bounds(PTC, 3, &v),
        vec![Bound::Must, Bound::MustNot, Bound::May]
    );
    let held = w.holdings(b10);

    // A proposer that sets b's bit: every member refuses and keeps all
    // three keys.
    let bad = w.child(11, b10, &[true, true, true]);
    let (none, refusals, _) = w.act(0..N, bad, &[bad], &v, &held, b10);
    assert!(none.is_empty());
    assert!(refusals.iter().all(|r| r.reason == Reason::BadSeen));
    assert!(w.panel.committee.refused(&b10, &refusals));
    assert!(
        w.keepers
            .iter()
            .all(|k| sent.iter().all(|s| k.holds(&s.label)))
    );

    let b11 = w.child(12, b10, &[true, false, true]);
    let (responses, _, _) = w.act(0..N, b11, &[b11], &v, &held, b10);
    assert_eq!(responses.len(), N);
    assert_eq!(
        w.open(&sent[0], &w.panel.keys(&b10, 0, &responses)),
        Ok(a.tx.clone())
    );
    assert_eq!(
        w.open(&sent[2], &w.panel.keys(&b10, 2, &responses)),
        Ok(c.tx.clone())
    );
    // b's ciphertext was broadcast and is public. No response holds a key
    // for it, the keys of the other tickets are not its keys, and nothing
    // a member still holds gives one.
    for r in &responses {
        assert_eq!(r.seen, vec![0, 2]);
        assert_eq!(r.keys.len(), 2);
        assert_eq!(r.key(1), None);
    }
    assert!(w.panel.keys(&b10, 1, &responses).is_empty());
    for j in [0, 2] {
        assert_eq!(
            w.open(&sent[1], &w.panel.keys(&b10, j, &responses)),
            Err(Error::Inconsistent)
        );
    }
    for (i, k) in w.keepers.iter_mut().enumerate() {
        assert!(erased(k, 10));
        assert_eq!(
            k.accept(&w.chain, &w.panel, &sent[1].deliveries[i]),
            Err(Error::Erased)
        );
    }
}

#[test]
fn members_without_their_delivery_are_tolerated_up_to_n_minus_t() {
    let mut w = world(T);
    let (a, b) = (user(1), user(2));
    let g = w.chain.genesis;
    let b10 = w.block(10, g, &[&a, &b]);
    let (sa, sb) = (w.seal(&a, b10, 0), w.seal(&b, b10, 1));
    // a's deliveries reach five members, b's reach four. Both encrypted
    // transactions reach the whole timeliness committee.
    w.deliver(&sa, 0..T);
    w.deliver(&sb, 0..T - 1);
    let v = votes(&w.chain, b10, &[&sa, &sb], &[PTC, PTC]);
    assert_eq!(bounds(PTC, 2, &v), vec![Bound::Must; 2]);
    let held = w.holdings(b10);
    assert_eq!(w.panel.holders(&b10, 2, &held), vec![T, T - 1]);
    // A holding counts once per member and only under its signature.
    let mut forged = held[6].clone();
    forged.held = vec![true, true];
    let mut padded = vec![forged];
    padded.extend(held.clone());
    padded.push(held[0].clone());
    assert_eq!(w.panel.holders(&b10, 2, &padded), vec![T, T - 1]);

    // A bitfield that sets b's bit: too few members hold its key, so no
    // member answers, and none erases anything.
    let bad = w.child(11, b10, &[true, true]);
    let (none, refusals, _) = w.act(0..N, bad, &[bad], &v, &held, b10);
    assert!(none.is_empty());
    assert!(refusals.iter().all(|r| r.reason == Reason::BadSeen));
    assert_eq!(refusals.len(), N);
    assert!(w.keepers[0].holds(&sa.label) && w.keepers[0].holds(&sb.label));

    // With a's bit alone, the five keys open a's ticket; the two members
    // that never got a delivery answer without a key.
    let b11 = w.child(12, b10, &[true, false]);
    let (responses, _, _) = w.act(0..N, b11, &[b11], &v, &held, b10);
    assert_eq!(responses.len(), N);
    assert!(responses[T..].iter().all(|r| r.keys.is_empty()));
    let keys = w.panel.keys(&b10, 0, &responses);
    assert_eq!(keys.len(), T);
    assert_eq!(w.open(&sa, &keys), Ok(a.tx.clone()));
    assert_eq!(w.open(&sa, &keys[1..]), Err(Error::Insufficient));
    // No honest member is named for having held a key and kept it back.
    for (h, r) in held.iter().zip(&responses) {
        let pair = Withheld {
            holding: h.clone(),
            response: r.clone(),
        };
        assert_eq!(pair.verify(&w.panel), Err(Error::NotExcluded));
    }
    // b's ticket was not seen: its four keys are gone.
    assert!(w.keepers.iter().all(|k| erased(k, 10)));
}

/// `hold` is the margin against a member that says it holds a key and
/// then keeps it back.
#[test]
fn a_holder_that_withholds_is_named_and_hold_bounds_the_damage() {
    // hold = t. Five members hold the key and say so; member 4 is corrupt.
    let mut w = world(T);
    let a = user(1);
    let g = w.chain.genesis;
    let b10 = w.block(10, g, &[&a]);
    let sa = w.seal(&a, b10, 0);
    w.deliver(&sa, 0..T);
    let v = votes(&w.chain, b10, &[&sa], &[PTC]);
    let held = w.holdings(b10);
    let b11 = w.child(11, b10, &[true]);
    let silent = w.keepers[4].sign_response(b10, vec![0], vec![]);
    let (mut responses, _, _) = w.act(0..4, b11, &[b11], &v, &held, b10);
    responses.extend(w.act(5..N, b11, &[b11], &v, &held, b10).0);
    responses.push(silent.clone());
    // The ticket is seen and four keys exist: it cannot be opened.
    let keys = w.panel.keys(&b10, 0, &responses);
    assert_eq!(keys.len(), T - 1);
    assert_eq!(w.open(&sa, &keys), Err(Error::Insufficient));
    // The corrupt member's two signatures name it, and its ticket.
    let pair = Withheld {
        holding: held[4].clone(),
        response: silent.clone(),
    };
    assert_eq!(pair.verify(&w.panel), Ok((id(4), 0)));
    // They name no one else, and not under another member's holding.
    let other = Withheld {
        holding: held[3].clone(),
        response: silent,
    };
    assert_eq!(other.verify(&w.panel), Err(Error::WrongLabel));

    // hold = t + 1. The same five holders do not make the ticket seen.
    let mut w = world(T + 1);
    let b10 = w.block(10, g, &[&a]);
    let sa = w.seal(&a, b10, 0);
    w.deliver(&sa, 0..T);
    let v = votes(&w.chain, b10, &[&sa], &[PTC]);
    let held = w.holdings(b10);
    let b11 = w.child(11, b10, &[true]);
    let (none, refusals, _) = w.act(0..N, b11, &[b11], &v, &held, b10);
    assert!(none.is_empty());
    assert!(refusals.iter().all(|r| r.reason == Reason::BadSeen));
    // A corrupt member's claim to hold it gets the bit set, and then the
    // five that do hold it still open the ticket.
    let mut claimed = held.clone();
    claimed[6] = w.keepers[6].claim(b10, vec![true]);
    assert_eq!(w.panel.holders(&b10, 1, &claimed), vec![T + 1]);
    let (responses, _, _) = w.act(0..N, b11, &[b11], &v, &claimed, b10);
    let keys = w.panel.keys(&b10, 0, &responses);
    assert_eq!(keys.len(), T);
    assert_eq!(w.open(&sa, &keys), Ok(a.tx.clone()));
}

#[test]
fn a_bad_delivery_is_rejected_before_anything_is_stored() {
    let mut w = world(T);
    let (victim, mallory) = (user(1), user(66));
    let g = w.chain.genesis;
    let b10 = w.block(10, g, &[&victim, &mallory]);
    let sv = w.seal(&victim, b10, 0);
    let good = sv.deliveries[2].clone();
    let mut cases: Vec<(&str, Delivery, Error)> = Vec::new();
    let mut case = |name, edit: &dyn Fn(&mut Delivery), error| {
        let mut d = good.clone();
        edit(&mut d);
        cases.push((name, d, error));
    };
    case(
        "another member's delivery",
        &|d| *d = sv.deliveries[3].clone(),
        Error::Position,
    );
    case(
        "another member's part under this position",
        &|d| {
            d.part = sv.deliveries[3].part.clone();
            d.part.position = 2;
        },
        Error::Key,
    );
    case(
        "an unknown block",
        &|d| d.warrant.block = [9; 32],
        Error::Unknown,
    );
    case("no such ticket", &|d| d.warrant.index = 2, Error::Unknown);
    case(
        "another ticket of the block",
        &|d| d.warrant.index = 1,
        Error::WrongLabel,
    );
    case(
        "another threshold",
        &|d| d.warrant.head[PRE - 4] ^= 1,
        Error::WrongLabel,
    );
    case(
        "another committee size",
        &|d| d.warrant.head[PRE - 2] ^= 1,
        Error::WrongLabel,
    );
    case(
        "another root",
        &|d| d.warrant.head[PRE] ^= 1,
        Error::Signature,
    );
    case(
        "another ciphertext",
        &|d| d.warrant.rest[0] ^= 1,
        Error::Signature,
    );
    case(
        "a changed ML-KEM ciphertext",
        &|d| d.part.kem[7] ^= 1,
        Error::Key,
    );
    case(
        "a short ML-KEM ciphertext",
        &|d| d.part.kem.truncate(1087),
        Error::Encoding,
    );
    case(
        "a changed masked key",
        &|d| d.part.masked[0] ^= 1,
        Error::Key,
    );
    case("a changed path", &|d| d.part.path[1][0] ^= 1, Error::Key);
    case("a short path", &|d| d.part.path.truncate(2), Error::Key);
    // Anyone can encapsulate to a member's public key. Mallory seals a key
    // of her own under the victim's context and signs with her own ticket
    // key: everything in it is consistent except the holder.
    let slot_keys: Vec<[u8; 1184]> = w
        .keepers
        .iter()
        .map(|k| k.member.key(10, 0).unwrap().key)
        .collect();
    let own = seal(&sv.label, T, &slot_keys, b"mine").unwrap();
    let forged = Etx::new(b10, 0, mallory.key(), own.public).unwrap();
    cases.push((
        "a delivery that the ticket's holder did not sign",
        Delivery {
            warrant: forged.warrant().unwrap(),
            part: own.parts[2].clone(),
        },
        Error::Signature,
    ));
    // The holder itself signs a header with a threshold of its own, or
    // one for another context. Its signature is good; the header is not
    // one the committee opens. (A test may sign twice with a one-time key.)
    for (name, label, t) in [
        (
            "the holder's own header with another threshold",
            sv.label,
            1,
        ),
        (
            "the holder's own header for another context",
            context(&b10, 1, &victim.ticket.id()),
            T,
        ),
    ] {
        let own = seal(&label, t, &slot_keys, b"mine").unwrap();
        let etx = Etx::new(b10, 0, victim.key(), own.public).unwrap();
        cases.push((
            name,
            Delivery {
                warrant: etx.warrant().unwrap(),
                part: own.parts[2].clone(),
            },
            Error::WrongLabel,
        ));
    }
    for (name, d, error) in &cases {
        let k = &mut w.keepers[2];
        assert_eq!(k.accept(&w.chain, &w.panel, d), Err(*error), "{name}");
        assert!(!k.holds(&sv.label), "{name}");
        assert_eq!(k.state(), 0, "{name}");
        assert_eq!(k.holding(&w.chain, b10).unwrap().held, vec![false, false]);
    }

    // The real one is stored, once.
    let k = &mut w.keepers[2];
    assert_eq!(k.accept(&w.chain, &w.panel, &good), Ok(()));
    assert_eq!(k.holding(&w.chain, b10).unwrap().held, vec![true, false]);
    let first = k.leak(&w.chain, b10, &[0]);
    assert_eq!(k.accept(&w.chain, &w.panel, &good), Err(Error::Duplicate));
    // A holder that signs a second ciphertext for its ticket (and so gives
    // up its one-time key) does not replace the key a member holds.
    let again = seal(&sv.label, T, &slot_keys, b"other").unwrap();
    let second = Etx::new(b10, 0, victim.key(), again.public).unwrap();
    let d = Delivery {
        warrant: second.warrant().unwrap(),
        part: again.parts[2].clone(),
    };
    assert_eq!(k.accept(&w.chain, &w.panel, &d), Err(Error::Duplicate));
    assert_eq!(k.leak(&w.chain, b10, &[0]), first);
    assert_eq!(k.state(), 64 + 32 * 3);
}

#[test]
fn a_signed_key_for_a_block_that_lost_names_its_member_and_no_honest_one() {
    let mut w = world(T);
    let (victim, attacker) = (user(1), user(66));
    let g = w.chain.genesis;
    let b10 = w.block(10, g, &[&victim]);
    let x10 = w.block(10, g, &[&attacker]);
    let sv = w.seal(&victim, b10, 0);
    let sx = w.seal(&attacker, x10, 0);
    w.deliver(&sv, 0..N);
    w.deliver(&sx, 0..N);
    // Every k_i is the sender's own: the victim (or whoever took over its
    // machine) holds all seven, and their paths.
    let known: Vec<Key> = w
        .keepers
        .iter()
        .map(|k| k.leak(&w.chain, b10, &[0])[0].1)
        .collect();
    let path = |i: usize| sv.deliveries[i].part.path.clone();
    let warrant = sv.etx.warrant().unwrap();

    // Member 3 is corrupt: it signs its key for the victim's ticket.
    let leak = w.keepers[3].sign_response(b10, vec![0], vec![(0, known[3])]);
    // The other block wins.
    let v = votes(&w.chain, x10, &[&sx], &[PTC]);
    let held = w.holdings(x10);
    let x11 = w.child(11, x10, &[true]);
    let (responses, _, paths) = w.act(0..N, x11, &[x11], &v, &held, x10);
    assert_eq!(responses.len(), N);

    let evidence = Unseen {
        response: leak.clone(),
        warrant: warrant.clone(),
        path: path(3),
    };
    assert_eq!(evidence.verify(&w.panel, &w.chain, false), Ok(id(3)));
    // Had the ticket been seen in the final chain, it would be no evidence.
    assert_eq!(
        evidence.verify(&w.panel, &w.chain, true),
        Err(Error::NotExcluded)
    );
    // One key is one share of five.
    assert_eq!(w.open(&sv, &[(3, known[3])]), Err(Error::Insufficient));

    // The same key under any other member's name fails. The sender can
    // publish member 4's key and path, but not member 4's signature.
    for i in (0..N).filter(|&i| i != 3) {
        let mut renamed = leak.clone();
        renamed.member = id(i);
        let forged = Unseen {
            response: renamed,
            warrant: warrant.clone(),
            path: path(3),
        };
        assert_eq!(
            forged.verify(&w.panel, &w.chain, false),
            Err(Error::Signature)
        );
    }
    let framed = Unseen {
        response: Response {
            member: id(4),
            block: b10,
            seen: vec![0],
            keys: vec![(0, known[4])],
            signature: leak.signature.clone(),
        },
        warrant: warrant.clone(),
        path: path(4),
    };
    assert_eq!(
        framed.verify(&w.panel, &w.chain, false),
        Err(Error::Signature)
    );
    // Member 3 signing another member's key names nobody: it is not the
    // key at member 3's leaf.
    let borrowed = Unseen {
        response: w.keepers[3].sign_response(b10, vec![0], vec![(0, known[4])]),
        warrant: warrant.clone(),
        path: path(4),
    };
    assert_eq!(borrowed.verify(&w.panel, &w.chain, false), Err(Error::Key));
    // Signing the victim's key under the name of the block that won does
    // not hide it: the path shows which ticket the key belongs to.
    let disguised = Unseen {
        response: w.keepers[3].sign_response(x10, vec![0], vec![(0, known[3])]),
        warrant: warrant.clone(),
        path: path(3),
    };
    assert_eq!(disguised.verify(&w.panel, &w.chain, false), Ok(id(3)));

    // An honest response answers the block that won. It is no evidence for
    // the block that lost, and none for its own while that ticket is seen.
    let xw = sx.etx.warrant().unwrap();
    for (i, r) in responses.iter().enumerate() {
        assert_eq!(r.block, x10);
        let cross = Unseen {
            response: r.clone(),
            warrant: warrant.clone(),
            path: path(i),
        };
        assert_eq!(cross.verify(&w.panel, &w.chain, false), Err(Error::Key));
        let own = Unseen {
            response: r.clone(),
            warrant: xw.clone(),
            path: paths[i][&0].clone(),
        };
        assert_eq!(
            own.verify(&w.panel, &w.chain, true),
            Err(Error::NotExcluded)
        );
        // The evidence is only as final as the confirmation: if the chain
        // that is finalized later does not hold this block, the same
        // object names the honest member.
        assert_eq!(own.verify(&w.panel, &w.chain, false), Ok(id(i)));
    }

    // A member that signs a key that is not its key spoils an opening
    // without paths. With paths it is skipped, and once the ciphertext is
    // open its signature is evidence.
    let lie = w.keepers[5].sign_response(x10, vec![0], vec![(0, [9; 32])]);
    // A key under a name that did not sign it is not taken at all.
    let mut unsigned = lie.clone();
    unsigned.member = id(4);
    assert!(w.panel.keys(&x10, 0, &[unsigned]).is_empty());
    let mut answers = vec![lie.clone()];
    answers.extend(responses.iter().filter(|r| r.member != id(5)).cloned());
    let keys = w.panel.keys(&x10, 0, &answers);
    assert_eq!(keys.len(), N);
    assert_eq!(w.open(&sx, &keys), Err(Error::Inconsistent));
    let proved: Vec<Proved> = keys
        .iter()
        .map(|(i, k)| (*i, *k, paths[*i][&0].clone()))
        .collect();
    let opened = open_proved(&sx.etx.ciphertext, &sx.label, T, N, &proved).unwrap();
    assert_eq!(opened.plaintext, attacker.tx);
    assert!(wrong_key(&w.panel, &lie, 0, &opened));
    assert!(
        responses
            .iter()
            .all(|r| !wrong_key(&w.panel, r, 0, &opened))
    );
}

#[test]
fn a_sender_that_seals_wrongly_is_shown_by_t_proved_keys() {
    let mut w = world(T);
    let a = user(1);
    let g = w.chain.genesis;
    let b10 = w.block(10, g, &[&a]);
    // The sender builds an honest ciphertext, changes one masked share and
    // signs the result. Headers, keys and paths stay good, so every member
    // accepts its delivery.
    let slot_keys: Vec<[u8; 1184]> = w
        .keepers
        .iter()
        .map(|k| k.member.key(10, 0).unwrap().key)
        .collect();
    let label = context(&b10, 0, &a.ticket.id());
    let mut sealed = seal(&label, T, &slot_keys, &a.tx).unwrap();
    sealed.public[HEAD + WRAP * 6] ^= 1;
    let etx = Etx::new(b10, 0, a.key(), sealed.public).unwrap();
    let warrant = etx.warrant().unwrap();
    let sent = Sent {
        deliveries: sealed
            .parts
            .into_iter()
            .map(|part| Delivery {
                warrant: warrant.clone(),
                part,
            })
            .collect(),
        etx,
        label,
    };
    w.deliver(&sent, 0..N);
    let v = votes(&w.chain, b10, &[&sent], &[PTC]);
    assert_eq!(bounds(PTC, 1, &v), vec![Bound::Must]);
    let held = w.holdings(b10);
    let b11 = w.child(11, b10, &[true]);
    let (responses, _, paths) = w.act(0..N, b11, &[b11], &v, &held, b10);
    let keys = w.panel.keys(&b10, 0, &responses);
    // Every set of openers gets the same answer.
    assert_eq!(w.open(&sent, &keys[..T]), Err(Error::Inconsistent));
    assert_eq!(w.open(&sent, &keys[2..]), Err(Error::Inconsistent));
    // t keys with their paths show every validator that the sender is at
    // fault: the ticket is not executed, and no member is blamed.
    let proved: Vec<Proved> = keys
        .iter()
        .map(|(i, k)| (*i, *k, paths[*i][&0].clone()))
        .collect();
    let bad = Outcome::Bad(proved[..T].to_vec());
    assert_eq!(w.panel.settle(&w.chain, &sent.etx, &bad), Ok(None));
    assert_eq!(
        w.panel
            .settle(&w.chain, &sent.etx, &Outcome::Bad(proved[..T - 1].to_vec())),
        Err(Error::Insufficient)
    );
}

#[test]
fn finality_a_void_and_a_rejected_payload_erase_what_was_delivered() {
    let mut w = world(T);
    let (victim, other, late) = (user(1), user(2), user(3));
    let g = w.chain.genesis;
    // Fork 1: the victim's ticket in the block of slot 10. Fork 2 has no
    // block in slot 10 and wins.
    let b10 = w.block(10, g, &[&victim]);
    let sv = w.seal(&victim, b10, 0);
    w.deliver(&sv, 0..N);
    let c11 = w.block(11, g, &[&other]);
    let so = w.seal(&other, c11, 0);
    w.deliver(&so, 0..N);
    let c12 = w.child(12, c11, &[false]);
    let c13 = w.block(13, c12, &[&late]);
    let sl = w.seal(&late, c13, 0);
    w.deliver(&sl, 0..N);
    for (i, k) in w.keepers.iter_mut().enumerate() {
        // Finality of c12: the key for the block that lost goes, and the
        // lane of the empty slot with it.
        k.finalize(&w.chain, c12);
        assert!(!k.holds(&sv.label));
        assert_eq!(
            k.accept(&w.chain, &w.panel, &sv.deliveries[i]),
            Err(Error::Erased)
        );
        // Keys for blocks on the finalized chain and after it stay.
        assert!(k.holds(&so.label) && k.holds(&sl.label));
        // The circuit breaker voids slot 11.
        k.void(11);
        assert!(!k.holds(&so.label) && k.holds(&sl.label));
        assert!(erased_slot(k, 11));
    }
    // The payload of c13 is rejected: its tickets are void.
    w.chain.rejected.insert(c13);
    let c14 = w.child(14, c13, &[true]);
    let v = votes(&w.chain, c13, &[&sl], &[PTC]);
    let held = w.holdings(c13);
    let (responses, refusals, _) = w.act(0..N, c14, &[c14], &v, &held, c13);
    assert!(responses.is_empty() && refusals.is_empty());
    assert!(w.keepers.iter().all(|k| erased(k, 13)));
}

fn erased_slot(k: &Keeper, slot: u64) -> bool {
    k.stolen()
        .0
        .sealed_seed(k.member.schedule(), first(slot))
        .err()
        == Some(SchedError::Punctured)
}

/// A keeper decapsulates deliveries with its ticket keys, so its lanes are
/// sealed: a member whose leaves commit its seeds cannot be a keeper.
#[test]
#[should_panic(expected = "a keeper's lanes are sealed")]
fn a_keeper_of_released_lanes_is_refused() {
    Keeper::new(Member::new(id(0), 8..15, BITS).unwrap(), 0);
}

/// Every keeper's key for a ticket is under a leaf that commits no seed.
#[test]
fn delivery_keys_commit_no_seed() {
    let w = world(T);
    for (k, (record, _)) in w.keepers.iter().zip(&w.panel.committee.records) {
        let key = k.member.key(10, 0).unwrap();
        assert_eq!(key.ticket, first(10));
        assert_eq!(key.seeds, pqtr_sched::sealed_seeds());
        assert_eq!(key.verify(record, first(10)), Ok(()));
        assert_eq!(
            k.member.leak(10, &[0]).err(),
            Some(SchedError::NotReleasable)
        );
    }
}
