//! Unlinkable admission on a ticketed lane, end to end: keys bought in
//! public and minted by a cascade, a listed key as the reservation's
//! funding, keys fetched by one row opening, cells of one size.
use pqtr_core::{keccak, sig};
use pqtr_sched::*;
use zeroize::Zeroizing;

const CHAIN: u64 = 42;
const EPOCH: u64 = 7;
const BITS: u8 = 3;
const N: u32 = 4;
const T: usize = 3;
const CLASS: Class = Class { id: 5, payload: 64 };
const ACKS: u8 = 4;
const QUORUM: usize = 3;

fn lane_tag() -> Tag {
    Tag::round(Slot {
        chain_id: CHAIN,
        epoch: EPOCH,
        round: 60,
        outcome: 0,
    })
}

struct Operator {
    master: Master,
    epoch: Epoch,
}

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

fn one_time(label: &[u8], i: u8) -> OneTimeKey {
    OneTimeKey::from_seed(Zeroizing::new(keccak(&[label, &[i]])))
}

/// What a buyer keeps from its purchase to its cell.
struct Wallet {
    account: [u8; 32],
    id: u8,
}

impl Wallet {
    fn listed(&self) -> OneTimeKey {
        one_time(b"listed", self.id)
    }
    fn signer(&self) -> OneTimeKey {
        one_time(b"cell", self.id)
    }
}

/// Three accounts buy one key each. The list they get is charged for
/// their reservations by the lane's resolver, their cells have one length,
/// and the block's two orders open while the third stays sealed. An
/// unlisted key, a spent key and a spend for another holder reserve
/// nothing and cost nothing.
#[test]
fn a_listed_key_reserves_a_ticket_and_its_cell_is_uniform() {
    let lane = lane_tag();
    let mut ops: Vec<Operator> = (0..N)
        .map(|id| {
            let master = Master::generate().unwrap();
            let epoch = master.commit_ticketed(id, &[], &[(lane, BITS)]).unwrap();
            Operator { master, epoch }
        })
        .collect();
    let commitments: Vec<Commitment> = ops.iter().map(|o| o.epoch.commitment()).collect();
    let columns: Vec<(Commitment, TicketColumn)> = ops
        .iter()
        .map(|o| (o.epoch.commitment(), o.epoch.publish_column(lane).unwrap()))
        .collect();
    let rows = TicketRows::derive(lane, BITS, &columns).unwrap();
    let record = rows.record().clone();

    // Buying is public: account, class, epoch, hidden keys.
    let wallets: Vec<Wallet> = (0..3u8)
        .map(|id| Wallet {
            account: [0xa0 + id; 32],
            id,
        })
        .collect();
    let mut mint = Cascade {
        mixers: (0..3).map(|_| Mixer::generate().unwrap()).collect(),
    };
    let purchases: Vec<Purchase> = wallets
        .iter()
        .map(|w| Purchase {
            account: w.account,
            class: CLASS.id,
            epoch: EPOCH,
            hidden: vec![mint.hide(&w.listed().holder(), &[w.id; 32]).unwrap()],
        })
        .collect();
    let mut list = KeyList::mint(CLASS.id, EPOCH, &purchases, &mut mint).unwrap();
    assert_eq!(list.keys().len(), 3);
    assert!(wallets.iter().all(|w| list.contains(&w.listed().holder())));

    // The lane, with its acknowledgers.
    let ack_keys: Vec<_> = (0..ACKS).map(|i| sig::keygen(&[200 + i; 32])).collect();
    let policy = Admission::new(
        ack_keys.iter().map(|k| k.0.clone()).collect(),
        QUORUM,
        1_000,
    )
    .unwrap();
    let mut acks: Vec<Acknowledger> = ack_keys
        .into_iter()
        .zip(0u16..)
        .map(|(k, i)| Acknowledger::new(i, k.1))
        .collect();
    let mut resolver = Resolver::new(CHAIN, EPOCH);
    let resolution = Resolution {
        kind: Kind::OwnChain,
        outcomes: 2,
        deadline: 1 << 20,
        verifier: vec![],
    };
    resolver
        .found_ticketed(lane.lane(), resolution, BITS, policy.clone())
        .unwrap();
    let mut height = 0u64;
    let mut block = || {
        height += 1;
        height
    };

    // What is refused costs nothing: a key that was never listed, and a
    // listed key's spend used for a holder it does not name.
    let ticket = resolver.next_free(lane).unwrap();
    let stranger = one_time(b"stranger", 0);
    let spend = Spend::new(
        CLASS.id,
        EPOCH,
        stranger,
        lane,
        wallets[0].signer().holder(),
    );
    assert_eq!(list.post(spend), Err(Error::NotListed));
    let thief = Reservation {
        ticket,
        holder: one_time(b"thief", 0).holder(),
    };
    let honest = Spend::new(
        CLASS.id,
        EPOCH,
        wallets[0].listed(),
        lane,
        wallets[0].signer().holder(),
    );
    let reference = list.post(honest).unwrap();
    assert_eq!(
        resolver.request(block(), &thief, &reference, &mut list),
        Err(Error::Unfunded)
    );
    assert_eq!(resolver.holder(ticket), None);
    assert_eq!(list.unspent(), 3);

    // Each wallet: spend, reserve, acknowledge, fetch one row, seal, sign.
    let payloads: [&[u8]; 3] = [b"buy 1", b"sell 40 at 17, good till the close", b""];
    let mut cells = Vec::new();
    for (w, payload) in wallets.iter().zip(payloads) {
        let holder = w.signer().holder();
        let spend = Spend::new(CLASS.id, EPOCH, w.listed(), lane, holder);
        let reference = list.post(spend).unwrap();
        let ticket = resolver.next_free(lane).unwrap();
        let r = Reservation { ticket, holder };
        resolver
            .request(block(), &r, &reference, &mut list)
            .unwrap();
        let grant = Grant {
            reservation: r,
            funding: reference,
        };
        let h = block();
        let signed = acks[..QUORUM]
            .iter_mut()
            .map(|a| a.ack(&policy, &[grant], h - 1).unwrap())
            .collect();
        resolver
            .acknowledge(h, &Receipt::new(vec![grant], h - 1, signed))
            .unwrap();

        let keys: Vec<(u16, [u8; 1184])> = ops
            .iter()
            .zip(0u16..)
            .map(|(o, p)| (p, o.epoch.publish_ticket(ticket).unwrap().key))
            .collect();
        let opening =
            RowOpening::decode(&rows.open(ticket, &keys).unwrap().encode(4).unwrap()).unwrap();
        let roster = Roster::ticketed_row(&record, &opening, ticket, &commitments).unwrap();
        let access = Access::new(vec![roster], &Formula::roster(0, T, 4)).unwrap();
        let ct = CLASS.seal(&access, b"lane 60", payload).unwrap();
        cells.push((Cell::new(r, w.signer(), ct).unwrap(), access));
    }
    assert_eq!(list.unspent(), 0);
    // A second spend of a spent key reserves nothing.
    let again = Spend::new(
        CLASS.id,
        EPOCH,
        wallets[1].listed(),
        lane,
        one_time(b"cell", 9).holder(),
    );
    assert_eq!(list.post(again), Err(Error::KeySpent));

    // One length, whatever the payload; and no record names an account.
    let wire: Vec<Vec<u8>> = cells.iter().map(|c| c.0.encode()).collect();
    assert!(wire.iter().all(|w| w.len() == wire[0].len()));
    for (cell, access) in &cells {
        assert_eq!(CLASS.check(access, &cell.ciphertext), Ok(()));
    }
    for w in &wallets {
        let named = |bytes: &[u8]| bytes.windows(32).any(|x| x == w.account);
        assert!(!wire.iter().any(|c| named(c)));
        assert!(!list.keys().iter().any(|k| named(k)));
    }

    // The block takes the first two cells.
    resolver.admit_cell(block(), &cells[0].0).unwrap();
    resolver.admit_cell(block(), &cells[1].0).unwrap();
    let h = block();
    resolver
        .submit(Kind::OwnChain, lane.lane(), h, &[0], &Named)
        .unwrap();
    resolver.commit(h).unwrap();
    let decision = resolver.decision(Kind::OwnChain, lane.lane()).unwrap();
    assert_eq!(decision.included(), Some(&[0u32, 1][..]));
    let releases: Vec<TicketRelease> = ops
        .iter_mut()
        .map(|o| {
            o.master
                .resolve_tickets(&o.epoch, &decision)
                .unwrap()
                .unwrap()
        })
        .collect();
    for ((cell, access), payload) in cells.iter().zip(payloads).take(2) {
        assert_eq!(
            CLASS
                .open(access, b"lane 60", &cell.ciphertext, &releases[..T])
                .unwrap(),
            payload
        );
    }
    let (left_out, access) = &cells[2];
    assert_eq!(
        CLASS
            .open(access, b"lane 60", &left_out.ciphertext, &releases)
            .err(),
        Some(Error::NotIncluded)
    );
}
