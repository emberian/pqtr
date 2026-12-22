//! What a sender downloads and what it sends for one ticketed order, by
//! each member's own key path and by a ticket row, for a full roster and
//! for smaller ones. Run with
//! `cargo run --release -p pqtr-sched --example ticket_bandwidth`.
use pqtr_sched::*;
use std::time::Instant;

const N: u32 = 100;
const BITS: u8 = TICKET_BITS;

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

fn main() {
    let lane = Tag::round(Slot {
        chain_id: 1,
        epoch: 1,
        round: 1,
        outcome: 0,
    });
    let ticket = Ticket::new(lane, BITS, 1234).unwrap();
    let t = Instant::now();
    let epochs: Vec<Epoch> = (0..N)
        .map(|id| {
            Master::generate()
                .unwrap()
                .commit_ticketed(id, &[], &[(lane, BITS)])
                .unwrap()
        })
        .collect();
    println!("commit {N} members, 2^{BITS} tickets: {:.0} ms", ms(t));
    let commitments: Vec<Commitment> = epochs.iter().map(Epoch::commitment).collect();

    // Before: one opening per member, each with its own path.
    let paths: Vec<(Commitment, PublishedTicketKey)> = epochs
        .iter()
        .map(|e| (e.commitment(), e.publish_ticket(ticket).unwrap()))
        .collect();
    let by_paths: usize = paths.iter().map(|p| p.1.encode().unwrap().len()).sum();
    let t = Instant::now();
    let roster = Roster::ticketed(ticket, &paths).unwrap();
    let check_paths = ms(t);
    println!("fetch by member paths: {by_paths} B, check {check_paths:.2} ms");
    let full = Access::new(vec![roster], &Formula::roster(0, 67, 100)).unwrap();
    let ct = full.encrypt(b"ctx", &[0u8; 32]).unwrap();
    println!("ciphertext 67 of 100, 32 B: {} B", ct.len());

    // The registry's side: columns in, record out.
    let columns: Vec<(Commitment, TicketColumn)> = epochs
        .iter()
        .map(|e| (e.commitment(), e.publish_column(lane).unwrap()))
        .collect();
    let column = columns[0].1.encode().unwrap().len();
    println!(
        "column: {column} B per member, {} B for all; key table {} B per member",
        column * N as usize,
        1184usize << BITS
    );
    let t = Instant::now();
    let rows = TicketRows::derive(lane, BITS, &columns).unwrap();
    println!("derive the row record from {N} columns: {:.0} ms", ms(t));
    let record = rows.record().clone();
    println!("row record: {} B", record.encode().unwrap().len());

    // After: one row opening, for all members and for the first m.
    for (m, k) in [(100u16, 67usize), (83, 50), (67, 34)] {
        let keys: Vec<(u16, [u8; 1184])> = (0..m)
            .map(|p| (p, paths[usize::from(p)].1.key))
            .collect();
        let opening = rows.open(ticket, &keys).unwrap();
        let wire = opening.encode(N as usize).unwrap();
        let cs = &commitments[..usize::from(m)];
        let t = Instant::now();
        let roster = Roster::ticketed_row(&record, &opening, ticket, cs).unwrap();
        let check = ms(t);
        let access = Access::new(vec![roster], &Formula::roster(0, k, usize::from(m))).unwrap();
        let ct = access.encrypt(b"ctx", &[0u8; 32]).unwrap();
        println!(
            "row, {k} of {m}: fetch {} B ({} proof hashes in the row), check {check:.2} ms, ciphertext {} B",
            wire.len(),
            opening.inner.len(),
            ct.len()
        );
    }
    let entry = rows.entry(ticket, 17).unwrap();
    let fraud = RowFraud::new(entry, &paths[17].1);
    println!("row fraud proof: {} B", fraud.encode().unwrap().len());

    // Admission: what a purchase posts per key, a spend, and a mint of a
    // whole list by a cascade of three mixers.
    println!("spend: {} B", Spend::LEN);
    for class in [
        Class { id: 0, payload: 256 },
        Class { id: 1, payload: 1500 },
    ] {
        println!(
            "class of {} B payloads, 67 of 100: every ciphertext {} B",
            class.payload,
            class.sealed_len(&full)
        );
    }
    let keys: Vec<[u8; 32]> = (0u32..1 << BITS)
        .map(|i| {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_le_bytes());
            k
        })
        .collect();
    let mut cascade = Cascade {
        mixers: (0..3).map(|_| Mixer::generate().unwrap()).collect(),
    };
    let t = Instant::now();
    let hidden: Vec<Vec<u8>> = keys
        .iter()
        .map(|k| cascade.hide(k, k).unwrap())
        .collect();
    let hide = ms(t) / keys.len() as f64;
    let purchase = Purchase {
        account: [0; 32],
        class: 0,
        epoch: 1,
        hidden,
    };
    let t = Instant::now();
    let list = KeyList::mint(0, 1, std::slice::from_ref(&purchase), &mut cascade).unwrap();
    println!(
        "cascade of 3: hidden key {} B (pad mint: 32 B), hide {hide:.3} ms, mint {} keys {:.0} ms",
        cascade.hidden_len(),
        list.keys().len(),
        ms(t)
    );
}
