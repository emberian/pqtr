//! Ticket rows: a sender checks the keys of its ticket with one path, for
//! all members or for some of them.
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_sched::*;

const CHAIN: u64 = 42;
const EPOCH: u64 = 7;
const BITS: u8 = 3;
const N: u32 = 5;

fn tag(lane: u64) -> Tag {
    Tag::round(Slot {
        chain_id: CHAIN,
        epoch: EPOCH,
        round: lane,
        outcome: 0,
    })
}

struct Operator {
    master: Master,
    epoch: Epoch,
}

fn operators(lane: Tag) -> Vec<Operator> {
    (0..N)
        .map(|id| {
            let master = Master::generate().unwrap();
            // Member ids are not positions.
            let epoch = master
                .commit_ticketed(10 + 3 * id, &[], &[(lane, BITS)])
                .unwrap();
            Operator { master, epoch }
        })
        .collect()
}

fn columns(ops: &[Operator], lane: Tag) -> Vec<(Commitment, TicketColumn)> {
    ops.iter()
        .map(|o| (o.epoch.commitment(), o.epoch.publish_column(lane).unwrap()))
        .collect()
}

fn row(ops: &[Operator], ticket: Ticket, positions: &[u16]) -> Vec<(u16, [u8; 1184])> {
    positions
        .iter()
        .map(|&p| {
            let key = ops[usize::from(p)].epoch.publish_ticket(ticket).unwrap().key;
            (p, key)
        })
        .collect()
}

fn commitments(ops: &[Operator], positions: &[u16]) -> Vec<Commitment> {
    positions
        .iter()
        .map(|&p| ops[usize::from(p)].epoch.commitment())
        .collect()
}

const ALL: [u16; 5] = [0, 1, 2, 3, 4];

/// A roster built from a row opening is the roster built from the members'
/// own paths: the two policies have one digest, so a ciphertext sealed by
/// either opens under the other. A row also opens for some of the members.
#[test]
fn a_row_gives_the_roster_that_the_members_paths_give() {
    let lane = tag(1);
    let ops = operators(lane);
    let rows = TicketRows::derive(lane, BITS, &columns(&ops, lane)).unwrap();
    let record = rows.record().clone();
    assert_eq!(record.members, vec![10, 13, 16, 19, 22]);
    assert_eq!(RowRecord::decode(&record.encode().unwrap()).unwrap(), record);
    let ticket = Ticket::new(lane, BITS, 6).unwrap();

    let opening = rows.open(ticket, &row(&ops, ticket, &ALL)).unwrap();
    assert!(opening.inner.is_empty());
    let wire = opening.encode(ALL.len()).unwrap();
    assert_eq!(wire.len(), 46 + 4 + 5 * 1184 + 2 + 32 * usize::from(BITS));
    assert_eq!(RowOpening::decode(&wire).unwrap(), opening);
    assert!(RowOpening::decode(&wire[..wire.len() - 1]).is_err());
    let by_row = Access::new(
        vec![Roster::ticketed_row(&record, &opening, ticket, &commitments(&ops, &ALL)).unwrap()],
        &Formula::roster(0, 3, 5),
    )
    .unwrap();
    let paths: Vec<_> = ops
        .iter()
        .map(|o| {
            (
                o.epoch.commitment(),
                o.epoch.publish_ticket(ticket).unwrap(),
            )
        })
        .collect();
    let by_paths = Access::ticket_threshold(ticket, 3, &paths).unwrap();
    let releases: Vec<TicketRelease> = ops[1..4]
        .iter()
        .map(|o| o.master.ticket_release(&o.epoch, lane, &[2, 6]).unwrap())
        .collect();
    let ct = by_row.encrypt(b"ctx", b"sealed by the row").unwrap();
    assert_eq!(
        by_paths.decrypt(b"ctx", &ct, &releases).unwrap(),
        b"sealed by the row"
    );
    let ct = by_paths.encrypt(b"ctx", b"sealed by the paths").unwrap();
    assert_eq!(
        by_row.decrypt(b"ctx", &ct, &releases).unwrap(),
        b"sealed by the paths"
    );

    // Three of the five members, with one multiproof in the row.
    let some = [0u16, 2, 3];
    let part = rows.open(ticket, &row(&ops, ticket, &some)).unwrap();
    assert!(!part.inner.is_empty());
    let wire = part.encode(ALL.len()).unwrap();
    assert_eq!(
        wire.len(),
        46 + 4 + 2 * 3 + 3 * 1184 + 2 + 32 * (part.inner.len() + usize::from(BITS))
    );
    assert_eq!(RowOpening::decode(&wire).unwrap(), part);
    let small = Access::new(
        vec![Roster::ticketed_row(&record, &part, ticket, &commitments(&ops, &some)).unwrap()],
        &Formula::roster(0, 2, 3),
    )
    .unwrap();
    let ct = small.encrypt(b"ctx", b"to three").unwrap();
    let two: Vec<TicketRelease> = [0usize, 3]
        .iter()
        .map(|&i| ops[i].master.ticket_release(&ops[i].epoch, lane, &[6]).unwrap())
        .collect();
    assert_eq!(small.decrypt(b"ctx", &ct, &two).unwrap(), b"to three");
    // A member outside the roster adds nothing.
    let outside = ops[1].master.ticket_release(&ops[1].epoch, lane, &[6]).unwrap();
    assert_eq!(
        small.decrypt(b"ctx", &ct, &[two[0].clone(), outside]).err(),
        Some(Error::WrongMember)
    );
}

/// The marked-key attack against a row: whoever answers the fetch puts a
/// key of its own into the answer. Every such answer is refused, and so is
/// a row that is right but is not the ticket's, or not these members'.
#[test]
fn a_marked_key_in_a_row_is_refused() {
    let lane = tag(2);
    let ops = operators(lane);
    let rows = TicketRows::derive(lane, BITS, &columns(&ops, lane)).unwrap();
    let record = rows.record().clone();
    let ticket = Ticket::new(lane, BITS, 5).unwrap();
    let cs = commitments(&ops, &ALL);
    let honest = rows.open(ticket, &row(&ops, ticket, &ALL)).unwrap();
    let roster = |o: &RowOpening| Roster::ticketed_row(&record, o, ticket, &cs).map(|_| ());
    assert_eq!(roster(&honest), Ok(()));

    let marker = *kem::generate_key_pair([7; 64]).pk();
    // The server cannot even produce the opening from honest rows.
    let mut keys = row(&ops, ticket, &ALL);
    keys[2].1 = marker;
    assert_eq!(rows.open(ticket, &keys).err(), Some(Error::KeyMismatch));
    let mut marked = honest.clone();
    marked.keys[2].1 = marker;
    assert_eq!(roster(&marked), Err(Error::WrongRoot));
    // Another member's key in this member's place.
    let mut borrowed = honest.clone();
    borrowed.keys[2].1 = honest.keys[1].1;
    assert_eq!(roster(&borrowed), Err(Error::WrongRoot));
    // Another ticket's row, as it is and relabelled.
    let neighbour = Ticket::new(lane, BITS, 4).unwrap();
    let mut other = rows.open(neighbour, &row(&ops, neighbour, &ALL)).unwrap();
    assert_eq!(roster(&other), Err(Error::WrongSlot));
    other.ticket = ticket;
    assert_eq!(roster(&other), Err(Error::WrongRoot));
    // A changed path, and a record with another root or other members.
    let mut bent = honest.clone();
    bent.path[1][0] ^= 1;
    assert_eq!(roster(&bent), Err(Error::WrongRoot));
    let mut wrong = record.clone();
    wrong.root[0] ^= 1;
    assert_eq!(
        Roster::ticketed_row(&wrong, &honest, ticket, &cs).err(),
        Some(Error::WrongRoot)
    );
    let mut renamed = record.clone();
    renamed.members[2] += 1;
    assert_eq!(
        Roster::ticketed_row(&renamed, &honest, ticket, &cs).err(),
        Some(Error::WrongRoot)
    );
    // The registry records must be those of the row's members, in order.
    let mut swapped = cs.clone();
    swapped.swap(0, 1);
    assert_eq!(
        Roster::ticketed_row(&record, &honest, ticket, &swapped).err(),
        Some(Error::WrongMember)
    );
    let mut stale = cs.clone();
    stale[3].epoch += 1;
    assert_eq!(
        Roster::ticketed_row(&record, &honest, ticket, &stale).err(),
        Some(Error::WrongSlot)
    );
    assert_eq!(
        Roster::ticketed_row(&record, &honest, ticket, &cs[..4]).err(),
        Some(Error::InvalidAccess)
    );

    // Some of the members: a marked key, a moved position and a changed
    // or missing proof hash are refused.
    let some = [1u16, 4];
    let cs2 = commitments(&ops, &some);
    let part = rows.open(ticket, &row(&ops, ticket, &some)).unwrap();
    let roster = |o: &RowOpening| Roster::ticketed_row(&record, o, ticket, &cs2).map(|_| ());
    assert_eq!(roster(&part), Ok(()));
    let mut marked = part.clone();
    marked.keys[1].1 = marker;
    assert_eq!(roster(&marked), Err(Error::WrongRoot));
    let mut moved = part.clone();
    moved.keys[0].0 = 0;
    assert_eq!(roster(&moved), Err(Error::WrongRoot));
    let mut bent = part.clone();
    bent.inner[0][0] ^= 1;
    assert_eq!(roster(&bent), Err(Error::WrongRoot));
    let mut short = part.clone();
    short.inner.pop();
    assert_eq!(roster(&short), Err(Error::WrongRoot));
    let mut beyond = part.clone();
    beyond.keys[1].0 = 5;
    assert_eq!(roster(&beyond), Err(Error::WrongMember));
}

/// The registry derives the record from columns it has checked. A column
/// that is not the member's is refused, so no record is derived from it.
#[test]
fn rows_are_derived_from_checked_columns_only() {
    let lane = tag(3);
    let ops = operators(lane);
    let good = columns(&ops, lane);
    let rows = TicketRows::derive(lane, BITS, &good).unwrap();
    let (c, column) = &good[1];
    assert_eq!(column.verify(c, lane, BITS), Ok(()));
    let wire = column.encode().unwrap();
    assert_eq!(wire.len(), 4 + 41 + 1 + 32 * 8 + 32 + 5);
    assert_eq!(TicketColumn::decode(&wire).unwrap(), *column);
    assert!(TicketColumn::decode(&wire[1..]).is_err());

    let derive = |cols: &[(Commitment, TicketColumn)]| {
        TicketRows::derive(lane, BITS, cols).map(|r| r.record().root)
    };
    assert_eq!(derive(&good), Ok(rows.record().root));
    // One key hash replaced.
    let mut planted = good.clone();
    planted[1].1.key_hashes[3][0] ^= 1;
    assert_eq!(planted[1].1.verify(c, lane, BITS), Err(Error::WrongRoot));
    assert_eq!(derive(&planted), Err(Error::WrongRoot));
    // Two key hashes exchanged: the same set, other tickets.
    let mut exchanged = good.clone();
    exchanged[1].1.key_hashes.swap(2, 3);
    assert_eq!(derive(&exchanged), Err(Error::WrongRoot));
    // Another member's column under this member's record.
    let mut borrowed = good.clone();
    borrowed[1].1 = good[2].1.clone();
    assert_eq!(derive(&borrowed), Err(Error::WrongMember));
    // Another ticket space, another tag, a short column.
    assert_eq!(
        TicketRows::derive(lane, BITS + 1, &good).err(),
        Some(Error::WrongSlot)
    );
    assert_eq!(
        TicketRows::derive(tag(4), BITS, &good).err(),
        Some(Error::WrongSlot)
    );
    let mut short = good.clone();
    short[0].1.key_hashes.pop();
    assert_eq!(derive(&short), Err(Error::InvalidEncoding));
    // Members out of order or repeated have no record.
    let mut unordered = good.clone();
    unordered.swap(0, 1);
    assert_eq!(derive(&unordered), Err(Error::InvalidAccess));
    let mut twice = good.clone();
    twice[1] = good[0].clone();
    assert_eq!(derive(&twice), Err(Error::InvalidAccess));
    assert_eq!(derive(&[]), Err(Error::InvalidAccess));
    // A record over fewer members is another record.
    assert_ne!(derive(&good[..4]), Ok(rows.record().root));
}
