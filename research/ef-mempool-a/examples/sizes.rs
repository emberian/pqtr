//! Encoded sizes of the bindings at committee sizes up to 512: the slot,
//! ticket-bound and pad bindings, then the code-indexed one. Every member
//! really commits, seals and releases; the numbers are lengths of encoded
//! messages. Run: cargo run --release --example sizes
use ef_mempool_a::chain::context;
use ef_mempool_a::shares;
use ef_mempool_a::slot::{Committee, Member, lane, reservation};
use ef_mempool_a::ticketbound::{self, Stamper};
use pqtr_core::sig::SIG_LEN;
use pqtr_sched::{Cell, CodeIndex, OneTimeKey};
use std::time::Instant;

const BITS: u8 = 2;
const SLOT: u64 = 10;

fn main() {
    println!(
        "| m | t | etx (slot) | cell adds | ticket key | release, all 4 | release {{0,1}} | release {{0,2}} | etx (ticket-bound) | stamp | seed release | etx (pads) | pad |"
    );
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for m in [16u32, 128, 255, 256, 512] {
        let t = (2 * m as usize).div_ceil(3);
        let start = Instant::now();
        let members: Vec<Member> = (0..m)
            .map(|id| Member::new(id, SLOT..SLOT + 1, BITS).unwrap())
            .collect();
        let committee = Committee::of(&members, BITS, t);
        let keys: Vec<_> = members.iter().map(|x| x.key(SLOT, 0).unwrap()).collect();
        let key_len = keys[0].encode().unwrap().len();
        let access = committee.access(&[1; 32], SLOT, 0, &keys).unwrap();
        // The post's key encapsulation: the threshold layer carries a
        // 32-byte key; the transaction travels ahead under that key.
        let label = context(&[1; 32], 0, &[2; 32]);
        let ct = access.encrypt(&label, &[7; 32]).unwrap();
        let spend = || OneTimeKey::from_seed(zeroize::Zeroizing::new([5; 32]));
        let held = reservation(SLOT, BITS, 0, spend().holder()).unwrap();
        let cell = Cell::new(held, spend(), ct.clone()).unwrap();
        let release = |set: &[u32]| members[0].leak(SLOT, set).unwrap().encode().unwrap().len();
        let (all, half, odd) = (release(&[0, 1, 2, 3]), release(&[0, 1]), release(&[0, 2]));
        // Open with t releases, to time it.
        let releases: Vec<_> = members[..t]
            .iter()
            .map(|x| x.leak(SLOT, &[0, 1, 2, 3]).unwrap())
            .collect();
        let opening = Instant::now();
        assert_eq!(access.decrypt(&label, &ct, &releases).unwrap(), [7; 32]);
        let open_ms = opening.elapsed().as_secs_f64() * 1e3;

        // Ticket-bound keys.
        let stampers: Vec<Stamper> = (0..m).map(|id| Stamper::new(id, 0..1).unwrap()).collect();
        let ticket = [9u8; 32];
        let stamps: Vec<_> = stampers
            .iter()
            .map(|s| s.stamp(0, &ticket).unwrap())
            .collect();
        let who: Vec<_> = stampers.iter().map(|s| (s.id, s.verify.clone())).collect();
        let tb = ticketbound::access(t, &ticket, &who, &stamps).unwrap();
        let tb_ct = tb.encrypt(&label, &[7; 32]).unwrap();
        // A stamp: window, ticket, the schedule record, the key opening, a signature.
        let stamp_len =
            8 + 32 + (4 + 8 + 8 + 4 + 32) + stamps[0].key.encode().unwrap().len() + SIG_LEN;
        let seed_len = stampers[0]
            .release(0, &ticket)
            .unwrap()
            .encode()
            .unwrap()
            .len();

        // Pads. The toy envelope shares over GF(2^8): at most 255 members.
        // The keys of a pad are those of sealed lanes: no seed of theirs is released.
        let (pad_ct, pad_len) = if m <= 255 {
            let sealed: Vec<Member> = (0..m)
                .map(|id| Member::sealed(id, SLOT..SLOT + 1, BITS).unwrap())
                .collect();
            let raw: Vec<[u8; 1184]> = sealed.iter().map(|x| x.key(SLOT, 0).unwrap().key).collect();
            let c = shares::seal(&label, t, &raw, &[7; 32]).unwrap();
            let r = sealed[0].pad(SLOT, 0, 0, label, &c).unwrap();
            (
                c.len().to_string(),
                (4 + 4 + 32 + 32 + r.signature.len()).to_string(),
            )
        } else {
            ("-".into(), "-".into())
        };
        println!(
            "| {m} | {t} | {} | {} | {key_len} | {all} | {half} | {odd} | {} | {stamp_len} | {seed_len} | {pad_ct} | {pad_len} |",
            ct.len(),
            cell.encode().len() - ct.len(),
            tb_ct.len(),
        );
        eprintln!(
            "m = {m}: {:.1} s for everything, {open_ms:.1} ms to open with {t} releases; lane {:?}",
            start.elapsed().as_secs_f64(),
            lane(SLOT).slot.round
        );
    }
    indexed();
}

/// The code-indexed binding. One lane per slot with a key per symbol of
/// the field; a sender fetches the N selected keys once the block is known;
/// each member releases one leaf per slot. f = ⌊(N − 1)/3⌋, t = ⌈2N/3⌉,
/// and the smallest t that closes the twin is f + k.
fn indexed() {
    println!();
    println!(
        "| N | f | t | field, k | smallest closed t | etx | etx bytes per member | keys per member per slot | key table per member per slot | one selected key with paths | N selected keys | release (one leaf) | t releases |"
    );
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for n in [128usize, 256, 512] {
        let start = Instant::now();
        let code = CodeIndex::for_committee(n).unwrap();
        let (f, t) = ((n - 1) / 3, (2 * n).div_ceil(3));
        assert!(code.closes(f, t));
        let members: Vec<Member> = (0..n)
            .map(|i| Member::indexed(i as u32, i, code, SLOT..SLOT + 1).unwrap())
            .collect();
        let committee = Committee::indexed(&members, code, t).unwrap();
        let block = [1u8; 32];
        let keys: Vec<_> = members
            .iter()
            .enumerate()
            .map(|(i, x)| x.key(SLOT, code.index(&block, i)).unwrap())
            .collect();
        let key_len = keys[0].encode().unwrap().len();
        let fetch: usize = keys.iter().map(|k| k.encode().unwrap().len()).sum();
        let access = committee.access(&block, SLOT, 0, &keys).unwrap();
        let label = context(&block, 0, &[2; 32]);
        let ct = access.encrypt(&label, &[7; 32]).unwrap();
        let releases: Vec<_> = members
            .iter()
            .enumerate()
            .take(t)
            .map(|(i, x)| x.leak(SLOT, &[code.index(&block, i)]).unwrap())
            .collect();
        assert_eq!(access.decrypt(&label, &ct, &releases).unwrap(), [7; 32]);
        let release_len = releases[0].encode().unwrap().len();
        let released: usize = releases.iter().map(|r| r.encode().unwrap().len()).sum();
        let leaves = 1usize << code.bits();
        println!(
            "| {n} | {f} | {t} | GF(2^{}), {} | {} | {} | {:.1} | {leaves} | {} | {key_len} | {fetch} | {release_len} | {released} |",
            code.bits(),
            code.k(),
            f + code.k(),
            ct.len(),
            ct.len() as f64 / n as f64,
            leaves * 1184,
        );
        eprintln!("indexed N = {n}: {:.1} s", start.elapsed().as_secs_f64());
    }
}
