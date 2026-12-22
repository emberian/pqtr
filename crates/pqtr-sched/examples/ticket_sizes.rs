//! Sizes and rough timings of ticketed lanes at the default space: 4,096
//! tickets per tag, n = 100 members, threshold 67.
//!
//!     cargo run --release -p pqtr-sched --example ticket_sizes
//!
//! Every member really commits 4,096 keys and really releases; sizes are of
//! encoded messages. Timings are single runs on whatever else the machine
//! is doing.
use pqtr_core::{keccak, merkle::Tree, shake256};
use pqtr_sched::*;
use std::time::Instant;

const N: u32 = 100;
const T: usize = 67;
const BITS: u8 = TICKET_BITS;
const SPACE: u32 = 1 << BITS;
const INCLUDED: usize = 1024;

/// `count` distinct values below `below`, ascending, from a labelled seed.
fn sample(label: &str, draw: u32, below: u32, count: usize) -> Vec<u32> {
    let mut all: Vec<u32> = (0..below).collect();
    let mut stream = vec![0u8; 4 * count];
    shake256(
        &[b"ticket_sizes", label.as_bytes(), &draw.to_le_bytes()],
        &mut stream,
    );
    for (i, r) in stream.chunks(4).enumerate() {
        // The modulo bias is far below what these averages resolve.
        let r = u32::from_le_bytes(r.try_into().unwrap()) % (below - i as u32);
        all.swap(i, i + r as usize);
    }
    all.truncate(count);
    all.sort_unstable();
    all
}

/// The first 1,024 + holes tickets with `holes` of them left out.
fn prefix_with_holes(holes: usize, draw: u32) -> Vec<u32> {
    let len = (INCLUDED + holes) as u32;
    let out = sample("holes", draw, len, holes);
    (0..len).filter(|j| !out.contains(j)).collect()
}

/// (cover nodes, proof hashes) of a set; a function of the set alone.
fn shape(tree: &Tree, set: &[u32]) -> (usize, usize) {
    (
        cover(BITS, set).unwrap().len(),
        tree.multiproof(set).unwrap().len(),
    )
}

fn stats(name: &str, tree: &Tree, draws: u32, set: impl Fn(u32) -> Vec<u32>) {
    let shapes: Vec<(usize, usize)> = (0..draws).map(|d| shape(tree, &set(d))).collect();
    let span = |f: fn(&(usize, usize)) -> usize| {
        let v: Vec<usize> = shapes.iter().map(f).collect();
        (
            *v.iter().min().unwrap(),
            v.iter().sum::<usize>() as f64 / v.len() as f64,
            *v.iter().max().unwrap(),
        )
    };
    let (n, p) = (span(|s| s.0), span(|s| s.1));
    let bytes = span(|s| 37 * s.0 + 32 * s.1 + 91);
    println!(
        "{name:<28} draws {draws:>4}  nodes {:>4} / {:>7.1} / {:>4}  proof hashes {:>4} / {:>7.1} / {:>4}  bytes {:>6} / {:>8.0} / {:>6}",
        n.0, n.1, n.2, p.0, p.1, p.2, bytes.0, bytes.1, bytes.2
    );
}

fn main() {
    let lane = Tag::round(Slot {
        chain_id: 1,
        epoch: 0,
        round: 0,
        outcome: 0,
    });
    let all: Vec<u32> = (0..SPACE).collect();
    let patterns: Vec<(&str, Vec<u32>)> = vec![
        ("prefix of 1,024", (0..INCLUDED as u32).collect()),
        ("prefix, 1 hole", prefix_with_holes(1, 0)),
        ("prefix, 8 holes", prefix_with_holes(8, 0)),
        ("prefix, 32 holes", prefix_with_holes(32, 0)),
        (
            "random 1,024 of 4,096",
            sample("random", 0, SPACE, INCLUDED),
        ),
        ("random 256 of 4,096", sample("random", 0, SPACE, 256)),
        ("random 2,048 of 4,096", sample("random", 0, SPACE, 2048)),
        ("all 4,096", all.clone()),
    ];

    // Shapes over many draws need no keys: any tree of 4,096 leaves has the
    // same multiproof sizes.
    let dummy = Tree::new((0..SPACE).map(|j| keccak(&[&j.to_le_bytes()])).collect()).unwrap();
    println!(
        "== shape over draws: min / mean / max (bytes = 37 per node + 32 per hash + 91 fixed at one tag per schedule) =="
    );
    stats("prefix of 1,024", &dummy, 1, |_| {
        (0..INCLUDED as u32).collect()
    });
    for h in [1, 8, 32] {
        stats(&format!("prefix, {h} holes"), &dummy, 1000, |d| {
            prefix_with_holes(h, d)
        });
    }
    for k in [256, 1024, 2048] {
        stats(&format!("random {k} of 4,096"), &dummy, 1000, |d| {
            sample("random", d, SPACE, k)
        });
    }

    // The real thing, member by member. A member's public table is 4.85 MB
    // of keys, so only one is alive at a time.
    let probe = Ticket::new(lane, BITS, patterns[4].1[500]).unwrap();
    let mut members = Vec::new();
    let mut probe_releases = Vec::new();
    let mut sizes = vec![Vec::new(); patterns.len()];
    let mut nodes = vec![(0, 0); patterns.len()];
    let (mut commit, mut release, mut verify) =
        (0.0, vec![0.0; patterns.len()], vec![0.0; patterns.len()]);
    let mut state = (0, 0);
    let mut opening_len = 0;
    for id in 0..N {
        let mut master = Master::generate().unwrap();
        let t = Instant::now();
        let epoch = master.commit_ticketed(id, &[], &[(lane, BITS)]).unwrap();
        commit += t.elapsed().as_secs_f64();
        let c = epoch.commitment();
        members.push((c, epoch.publish_ticket(probe).unwrap()));
        for (i, (_, set)) in patterns.iter().enumerate() {
            let t = Instant::now();
            let r = master.ticket_release(&epoch, lane, set).unwrap();
            release[i] += t.elapsed().as_secs_f64();
            let t = Instant::now();
            r.verify_exact(&c, lane, BITS, set).unwrap();
            verify[i] += t.elapsed().as_secs_f64();
            sizes[i].push(r.encode().unwrap().len());
            nodes[i] = (r.cover.len(), r.proof.len());
            if i == 4 {
                opening_len = r.opening(probe.index).unwrap().encode().unwrap().len();
                probe_releases.push(r);
            }
        }
        let before = master.export().len();
        // What resolve_tickets leaves: the release above, then the erased lane.
        master.puncture_lane(lane);
        state = (before, master.export().len());
    }
    let ms = |total: f64| 1000.0 * total / f64::from(N);
    println!("\n== measured, n = {N}, M = {SPACE} ==");
    println!(
        "commit one ticketed tag: {:.1} ms per member ({SPACE} key generations, two trees)",
        ms(commit)
    );
    println!(
        "{:<24} {:>6} {:>7} {:>11} {:>12} {:>11} {:>10}",
        "included set", "nodes", "hashes", "B / member", "B at n=100", "release ms", "verify ms"
    );
    for (i, (name, set)) in patterns.iter().enumerate() {
        let per = sizes[i][0];
        assert!(
            sizes[i].iter().all(|&s| s == per),
            "size depends on the set alone"
        );
        assert_eq!(per, 37 * nodes[i].0 + 32 * nodes[i].1 + 91);
        println!(
            "{name:<24} {:>6} {:>7} {:>11} {:>12} {:>11.2} {:>10.2}   ({} tickets)",
            nodes[i].0,
            nodes[i].1,
            per,
            sizes[i].iter().sum::<usize>(),
            ms(release[i]),
            ms(verify[i]),
            set.len()
        );
    }

    // What a sender fetches and seals, and what an opener does.
    let key_len = members[0].1.encode().unwrap().len();
    println!(
        "\nticket key with paths: {key_len} B; a sender's fetch at n = {N}: {} B",
        key_len * N as usize
    );
    let t = Instant::now();
    let access = Access::ticket_threshold(probe, T, &members).unwrap();
    let roster = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let ct = access.encrypt(b"ctx", &[0u8; 32]).unwrap();
    let seal = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let plain = access.decrypt(b"ctx", &ct, &probe_releases[..T]).unwrap();
    let open = t.elapsed().as_secs_f64();
    assert_eq!(plain, [0u8; 32]);
    println!(
        "ciphertext of 32 B at n = {N}: {} B (a plain tag's: {} B)",
        ct.len(),
        ct.len() - 5
    );
    println!(
        "check {N} fetched keys: {:.2} ms; seal: {:.2} ms; open with {T} ticket releases: {:.2} ms",
        1000.0 * roster,
        1000.0 * seal,
        1000.0 * open
    );
    println!("ticket opening (evidence): {opening_len} B");

    // A cell: the reservation and a one-time signature over it and the
    // ciphertext. Times are means over 200 keys.
    let reps = 200;
    let (mut keygen, mut sign, mut check) = (0.0, 0.0, 0.0);
    let mut overhead = 0;
    for i in 0..reps {
        let t = Instant::now();
        let key = OneTimeKey::generate().unwrap();
        let holder = key.holder();
        keygen += t.elapsed().as_secs_f64();
        let r = Reservation {
            ticket: Ticket::new(lane, BITS, i).unwrap(),
            holder,
        };
        let t = Instant::now();
        let cell = Cell::new(r, key, ct.clone()).unwrap();
        sign += t.elapsed().as_secs_f64();
        let t = Instant::now();
        cell.verify().unwrap();
        check += t.elapsed().as_secs_f64();
        overhead = cell.encode().len() - ct.len();
    }
    let per = |x: f64| 1000.0 * x / f64::from(reps);
    println!(
        "cell overhead: {overhead} B; one-time key and holder: {:.3} ms; sign (with its own check): {:.3} ms; check a cell: {:.3} ms",
        per(keygen),
        per(sign),
        per(check)
    );
    println!(
        "master state: {} B before the slot, {} B after resolve_tickets",
        state.0, state.1
    );
}
