//! Sizes and single-thread timings of one dealing, and one lane end to end.
//! Timings are the fastest of the runs: the machine this was written on is
//! shared, and its medians moved by a factor of three between invocations.
//! Run: cargo run --release --offline -p slotkeys --example slotkeys_bench
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::sha3_256;
use pqtr_core::sig;
use slotkeys::deal::{Params, Statement, deal, secret_of, test_pair_key, verify};
use slotkeys::fq::Drbg;
use slotkeys::pair::{Pair, pair_id};
use slotkeys::slot::{Board, Cheat, Holder, Lane, Released, make, open, seal};
use std::time::Instant;

fn fastest(v: Vec<f64>) -> f64 {
    v.into_iter().fold(f64::INFINITY, f64::min)
}

fn time<T>(runs: usize, mut f: impl FnMut() -> T) -> (f64, T) {
    let mut times = Vec::with_capacity(runs);
    let mut last = None;
    for _ in 0..runs {
        let t = Instant::now();
        last = Some(f());
        times.push(t.elapsed().as_secs_f64() * 1e3);
    }
    (fastest(times), last.unwrap())
}

fn one_dealing(holders: usize, threshold: usize, bits: u32, log_n: u32) {
    let p = Params::new(holders, threshold, bits, log_n);
    let pair = kem::generate_key_pair([7; 64]);
    let s = secret_of(pair.sk());
    let lane = Lane {
        params: p,
        chain_id: 1,
        epoch: 1,
        lane: 1,
        outcomes: 1,
        holders: [0; 32],
    };
    let st = Statement {
        maker: 1,
        tag: lane.tag(0),
        ek: *pair.pk(),
        holders: lane.holders,
    };
    let mut rng = Drbg::new([1; 32]);
    let (t_deal, dealt) = time(9, || deal(&p, &st, &s, &mut rng, &test_pair_key));
    let (t_verify, checked) = time(9, || verify(&p, &st, &dealt.dealing).expect("verifies"));
    let (t_share, ok) = time(99, || {
        checked.share_ok(&dealt.dealing, &dealt.shares[holders / 2])
    });
    assert!(ok);
    let d = &dealt.dealing;
    let combos: usize = d
        .combos
        .iter()
        .map(|c| slotkeys::fq::packed_len(c.len()))
        .sum();
    println!(
        "({holders:4}, {threshold:4}) {bits:3}-bit N={:4} tau={:2} rho={:3} | proof {:6} B, combinations {:6} B, commitments {:6} B, share {:3} B | deal {:7.2} ms, verify {:7.2} ms, check one share {:6.3} ms | proof 2^-{:.1}, link 2^-{:.1}",
        1 << log_n,
        p.tau,
        p.rho,
        d.proof.encode().len(),
        combos,
        32 * d.commitments.len(),
        dealt.shares[0].encode().len(),
        t_deal,
        t_verify,
        t_share,
        p.proof_bits(),
        p.link_bits(),
    );
}

fn lane(holders: usize, threshold: usize, makers: usize, outcomes: u32, k: usize, need: usize) {
    let params = Params::new(holders, threshold, 64, 8);
    let lane = Lane {
        params,
        chain_id: 1,
        epoch: 1,
        lane: 9,
        outcomes,
        holders: sha3_256(&[b"body"]),
    };
    let tags = lane.tags();
    let mut board = Board::new(lane.clone());
    let mut hs: Vec<Holder> = (0..holders as u16).map(Holder::new).collect();
    let mut rng = Drbg::new([5; 32]);
    let mut posts = Vec::new();
    let mut t_make = Vec::new();
    for m in 0..makers as u32 {
        let (vk, sk) = sig::keygen(&sha3_256(&[b"maker", &m.to_le_bytes()]));
        board.register_signer(m, vk);
        let mut mine = Vec::new();
        for h in hs.iter_mut() {
            let secret = sha3_256(&[b"pair", &m.to_le_bytes(), &h.index.to_le_bytes()]);
            let theirs = Pair::new(secret, pair_id(m, h.index), &tags).unwrap();
            board.register_pair(m, h.index, theirs.public());
            h.add_pair(m, theirs);
            mine.push(Pair::new(secret, pair_id(m, h.index), &tags).unwrap());
        }
        let t = Instant::now();
        posts.push(make(&lane, m, &sk, &mut mine, &mut rng, &Cheat::default()));
        t_make.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let posted: usize = posts
        .iter()
        .map(|p| p.signature.len() + p.keys.iter().map(|k| k.bytes()).sum::<usize>())
        .sum();
    let envelopes: usize = posts
        .iter()
        .flat_map(|p| &p.keys)
        .flat_map(|k| &k.envelopes)
        .map(Vec::len)
        .sum();
    let t = Instant::now();
    for p in posts {
        board.submit(p).unwrap();
    }
    let t_submit = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let complaints: usize = hs.iter_mut().map(|h| h.read(&board).len()).sum();
    let t_read = t.elapsed().as_secs_f64() * 1e3 / holders as f64;
    assert_eq!(complaints, 0);
    board.close();
    let msg = vec![0u8; 256];
    let (t_seal, sealed) = time(9, || {
        seal(&board, 0, k, need, b"bench", &msg, &mut rng).unwrap()
    });
    let t = Instant::now();
    let released: Vec<Released> = hs.iter_mut().flat_map(|h| h.resolve(&board, 0)).collect();
    let t_release = t.elapsed().as_secs_f64() * 1e3 / holders as f64;
    let released_bytes: usize = released.iter().map(|r| r.share.encode().len()).sum();
    let (t_open, plain) = time(5, || {
        open(&mut board, &sealed, b"bench", &released).unwrap()
    });
    assert_eq!(plain, msg);
    println!(
        "lane: {makers} makers x {outcomes} outcomes, holders ({holders}, {threshold}), {k} keys need {need}\n  maker: {:.1} ms for its {outcomes} dealings; posted {} B per maker ({} B per key, of which envelopes {} B)\n  board: {:.1} ms to check one maker's post\n  holder: {:.2} ms to open and check its {} envelopes; publishes {} B at release ({:.3} ms)\n  sender: {:.2} ms to seal; ciphertext {} B for a 256 B message\n  opener: {:.1} ms to check shares, rebuild {need} keys and open",
        fastest(t_make),
        posted / makers,
        (posted / makers - 3309) / outcomes as usize,
        envelopes / makers / outcomes as usize,
        t_submit / makers as f64,
        t_read,
        makers * outcomes as usize,
        released_bytes / holders,
        t_release,
        t_seal,
        sealed.bytes(),
        t_open,
    );
}

fn main() {
    println!("one dealing of one ML-KEM-768 key (fastest of 9 runs, one thread)");
    for (c, r) in [(63, 49), (111, 92), (171, 137), (232, 202)] {
        one_dealing(c, r, 64, 8);
    }
    one_dealing(171, 137, 64, 11);
    one_dealing(171, 137, 128, 8);
    one_dealing(171, 137, 128, 11);
    one_dealing(800, 363, 64, 8);
    println!();
    lane(171, 137, 32, 2, 28, 26);
}
