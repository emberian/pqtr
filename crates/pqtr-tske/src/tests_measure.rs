//! Traffic and time of an honest generation and release. Ignored by default:
//! run one at a time, e.g.
//! `cargo test --release -p pqtr-tske measure_n16 -- --ignored --nocapture`.
use crate::dkg::{Board, Opening, Phase, Post, Public, signed_norm2};
use crate::kem::*;
use crate::params::*;
use crate::pool::PoolPublic;
use crate::release::*;
use crate::sim::*;
use crate::tests::*;
use pqtr_core::keccak;
use std::sync::Arc;
use std::time::Instant;

fn measure(n: usize, dealers: Option<usize>, slots_per_pool: usize) {
    let tag = format!("measure-{n}");
    let start = Instant::now();
    let committee = dealers.map(|c| sample_dealers(&keccak(&[b"committee", tag.as_bytes()]), n, c));
    let world = World::new(
        &tag,
        n,
        committee,
        slots(1..1 + slots_per_pool as u64, &[0]),
    );
    let setup = world.setup.clone();
    let c = setup.dealers.len();
    println!(
        "n = {n}, f = {}, degree = {}, dealers = {c}, slots = {slots_per_pool}",
        setup.f, setup.d
    );
    println!(
        "key norm capacity {NOISE_CAP}; projection budget {:.1}% of what a sign candidate accepts",
        100.0 * ACCEPT_MARGIN * projection_budget(c, setup.f) / AGG2 as f64
    );
    println!(
        "collusion threshold {} of 2f = {}",
        setup.privacy,
        2 * setup.f
    );
    println!("roster and setup: {:.1} s", start.elapsed().as_secs_f64());
    let start = Instant::now();
    let mut out = run_dkg(
        &setup,
        world.honest_except(&tag, &[]),
        &mut Silent,
        beacons(&tag),
    )
    .unwrap();
    println!(
        "generation: {:.1} s wall for the whole network",
        start.elapsed().as_secs_f64()
    );
    assert!(out.faults.is_empty() && out.absent.is_empty());

    let t = &out.traffic;
    let per_key = |bytes: u64| bytes as f64 / slots_per_pool as f64;
    let kb = |x: f64| x / 1000.0;
    let names = [
        "commit",
        "deal",
        "complain",
        "answer",
        "share-commit",
        "fingerprint",
        "fp-complain",
        "reveal",
    ];
    for (name, bytes) in names.iter().zip(t.board) {
        if bytes > 0 {
            println!(
                "  board {name:13} {:>12} B total, {:>10.1} B per poster",
                bytes,
                bytes as f64 / if name.starts_with("share") { n } else { c } as f64
            );
        }
    }
    println!("  private shares      {:>12} B total", t.private);
    let board: u64 = t.board.iter().sum();
    let dealer_board = t.board[Phase::Commit as usize]
        + t.board[Phase::Deal as usize]
        + t.board[Phase::Fingerprint as usize];
    println!("per key:");
    println!(
        "  a dealer sends            {:>10.1} kB privately and {:>8.2} kB to the board",
        kb(per_key(t.private) / c as f64),
        kb(per_key(dealer_board) / c as f64)
    );
    println!(
        "  a non-dealer sends        {:>10.3} kB (its share commitment, amortised over the pool)",
        kb(per_key(t.board[Phase::ShareCommit as usize]) / n as f64)
    );
    println!(
        "  average sent per validator{:>10.1} kB",
        kb(per_key(t.total()) / n as f64)
    );
    println!(
        "  a validator receives      {:>10.1} kB privately and reads {:>8.1} kB of board",
        kb(per_key(t.private) / n as f64),
        kb(per_key(board))
    );

    let pk = out.pool.public_key(0);
    let ct = encrypt_with(&pk, b"", b"", &[3; 32]);
    let start = Instant::now();
    let releases = release_all(&mut out, &world, 0);
    let signing = start.elapsed();
    let (body, sig) = releases[0].wire_len();
    let start = Instant::now();
    assert!(verify_release(&out.pool, &releases[0]).is_ok());
    let one = start.elapsed();
    let start = Instant::now();
    let key = combine(&out.pool, 0, &releases).unwrap();
    println!(
        "release: {body} B per validator plus a {sig} B signature; ciphertext {} B for an empty message",
        ct.wire_len()
    );
    println!(
        "  sign all {:.2} s, verify one {:.2} ms, verify all and combine {:.2} s",
        signing.as_secs_f64(),
        one.as_secs_f64() * 1e3,
        start.elapsed().as_secs_f64()
    );
    assert_eq!(decrypt(&pk, &key, &ct, b"").unwrap(), b"");
    println!("key norm {:.0}", (key_norm2(&pk, &key) as f64).sqrt());
}

#[test]
#[ignore]
fn measure_n16() {
    measure(16, None, 4);
}

#[test]
#[ignore]
fn measure_n100() {
    measure(100, None, 2);
}

#[test]
#[ignore]
fn measure_n100_committee() {
    measure(100, Some(34), 2);
}

/// A point in time on two clocks: this thread's time on a processor, which
/// other load on the machine does not stretch, and the wall clock.
#[derive(Clone, Copy)]
struct Stamp {
    cpu: Option<u64>,
    wall: Instant,
}

impl Stamp {
    /// Nanoseconds this thread has run, where the system reports them.
    fn thread_ns() -> Option<u64> {
        let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
        stat.split_whitespace().next()?.parse().ok()
    }

    fn now() -> Self {
        Self {
            cpu: Self::thread_ns(),
            wall: Instant::now(),
        }
    }

    /// Seconds of processor time (of wall time where there is no such
    /// clock) and of wall time since the stamp.
    fn elapsed(&self) -> (f64, f64) {
        let wall = self.wall.elapsed().as_secs_f64();
        let cpu = match (self.cpu, Self::thread_ns()) {
            (Some(a), Some(b)) => (b - a) as f64 / 1e9,
            _ => wall,
        };
        (cpu, wall)
    }
}

/// One seat's part of an honest generation at a roster too large to hold
/// whole in one process: seat 0 runs every phase as dealer and receiver
/// against a board that carries every dealer's real posts, and the other
/// seats exist only as the posts and the one opening each sends seat 0.
/// The byte counts are those of the whole protocol per seat; the times are
/// one validator's.
fn measure_seat(n: usize) {
    let tag = format!("seat-{n}");
    let start = Stamp::now();
    let world = World::new(&tag, n, None, slots(1..2, &[0]));
    let setup = world.setup.clone();
    println!(
        "n = {n}, f = {}, degree = {}, every seat deals, 1 slot; collusion threshold {}",
        setup.f, setup.d, setup.privacy
    );
    println!(
        "projection budget {:.1}% of what a sign candidate accepts",
        100.0 * ACCEPT_MARGIN * projection_budget(n, setup.f) / AGG2 as f64
    );
    println!("roster and setup: {:.1} s", start.elapsed().1);
    let clock = |label: &str, start: Stamp| {
        let (cpu, wall) = start.elapsed();
        println!("  {label:<58}{cpu:>9.3} s cpu {wall:>9.3} s wall")
    };
    let size = |p: &Post| p.wire_len() - crate::sig::SIG_LEN;
    let known = beacons(&tag);
    let mut board = Board::default();
    let mut others: Vec<Seat> = (1..n as Seat).collect();
    let post_all = |board: &mut Board, mine: Option<Post>, theirs: Vec<Post>| {
        for p in mine.into_iter().chain(theirs) {
            assert!(board.post(&setup, p));
        }
    };

    println!("seat 0, one validator's work per key:");
    let start = Stamp::now();
    let mut me = world.validator(&tag, 0);
    let commit = me.commit().unwrap();
    clock("phase 1: sample, share to n seats, commit", start);
    let commits = par_map(&mut others, |s| world.validator(&tag, *s).commit().unwrap());
    post_all(&mut board, Some(commit), commits);
    board.beacon1 = known.0;
    let mut public = Public::after_commit(&setup, &board);

    let start = Stamp::now();
    let deal = me.deal(&public).unwrap();
    let mut private = 0u64;
    for to in 0..n as Seat {
        let o = me.opening_for(to).unwrap();
        private += o.wire_len() as u64;
        if to == 0 {
            me.receive(0, o);
        }
    }
    clock("phase 2: public post and n private openings", start);
    let deal_bytes = size(&deal);
    // The other dealers generate again from their seeds: a dealing is 30 MB
    // at n = 2000 and is not kept.
    let dealt: Vec<(Post, Opening)> = par_map(&mut others, |s| {
        let mut v = world.validator(&tag, *s);
        v.commit();
        (v.deal(&public).unwrap(), v.opening_for(0).unwrap())
    });
    let (deals, openings): (Vec<Post>, Vec<Opening>) = dealt.into_iter().unzip();
    post_all(&mut board, Some(deal), deals);
    let received: u64 = openings.iter().map(|o| o.wire_len() as u64).sum();
    for o in openings {
        me.receive(o.dealer, o);
    }
    let start = Stamp::now();
    public.after_deal(&setup, &board);
    clock(
        "verdict on phase 2 (n dealers' fingerprint functionals)",
        start,
    );
    let start = Stamp::now();
    assert!(me.complain(&public).is_none());
    clock(
        "phase 3: check n openings against commitments and posts",
        start,
    );
    board.beacon_signs = known.1;
    let start = Stamp::now();
    public.after_answer(&setup, &board);
    clock("verdict on phase 4 (projection matrix)", start);
    assert_eq!(public.qualified.len(), n);

    let start = Stamp::now();
    let share_commit = me.share_commit(&public).unwrap();
    clock("phase 5: signed sums under 128 candidates, commit", start);
    let share_commit_bytes = size(&share_commit);
    post_all(&mut board, Some(share_commit), vec![]);
    board.beacon2 = known.2;
    public.after_share_commit(&setup, &board);

    let start = Stamp::now();
    let fingerprint = me.fingerprint(&public).unwrap();
    clock(
        "phase 6: release fingerprint, projection, its fingerprint",
        start,
    );
    let fingerprint_bytes = size(&fingerprint);
    let fingerprints = par_map(&mut others, |s| {
        let mut v = world.validator(&tag, *s);
        v.commit();
        v.fingerprint(&public).unwrap()
    });
    post_all(&mut board, Some(fingerprint), fingerprints);
    let start = Stamp::now();
    public.after_fingerprint(&setup, &board);
    clock("verdict on phase 6", start);
    let start = Stamp::now();
    assert!(me.fp_complain(&public).is_none());
    clock(
        "phase 7: check n dealers' fingerprints and projections",
        start,
    );
    public.after_fp_complain(&setup, &board);
    let start = Stamp::now();
    public.after_reveal(&setup, &board).unwrap();
    clock("verdict on phase 8 (choice of signs)", start);
    assert!(public.faults.is_empty() && public.rebuild.is_empty());
    let start = Stamp::now();
    me.settle(&public);
    clock("at the verdict: key shares, erase", start);

    let own: Vec<u64> = public
        .v
        .values()
        .map(|v| v[0].iter().map(|&x| (x as i64 * x as i64) as u64).sum())
        .collect();
    let projections: Vec<(Seat, &[i32])> = public
        .v
        .iter()
        .map(|(j, v)| (*j, v[0].as_slice()))
        .collect();
    println!(
        "projections: ||v||^2 from {} to {} (mean {EV2}, a dealer is named above {BV2})",
        own.iter().min().unwrap(),
        own.iter().max().unwrap()
    );
    println!(
        "signs: candidate {} of {CANDIDATES}; signed sum {:.2}% of what is accepted ({AGG2})",
        public.cand[0],
        100.0 * signed_norm2(&public.signs[0], &projections) as f64 / AGG2 as f64
    );

    let pool = Arc::new(PoolPublic::new(setup.clone(), public).expect("the verdict named every slot's signs"));
    let mut book = me.finish();
    let release = book
        .release(&world.keys[0], 0, keccak(&[b"block"]), keccak(&[b"cert"]))
        .unwrap();
    let start = Stamp::now();
    assert!(verify_release(&pool, &release).is_ok());
    let verify = start.wall.elapsed();
    let (body, sig) = release.wire_len();
    let ct = encrypt_with(&pool.public_key(0), b"", b"", &[3; 32]);

    let kb = |x: u64| x as f64 / 1000.0;
    println!(
        "per key, per dealer (signatures of {} B per post not counted):",
        crate::sig::SIG_LEN
    );
    println!(
        "  sends privately    {:>12.1} kB ({:.0} B to each seat)",
        kb(private),
        private as f64 / n as f64
    );
    println!(
        "  receives privately {:>12.1} kB",
        kb(received + private / n as u64)
    );
    println!("  posts, phase 1     {:>12} B", 33);
    println!(
        "  posts, phase 2     {:>12} B (one polynomial per pool)",
        deal_bytes
    );
    println!(
        "  posts, phase 5     {:>12} B (per pool)",
        share_commit_bytes
    );
    println!(
        "  posts, phase 6     {:>12} B (t, release fingerprint, projection; two polynomials per pool)",
        fingerprint_bytes
    );
    let posts = 33 + deal_bytes + share_commit_bytes + fingerprint_bytes;
    println!(
        "  reads from the board {:>10.1} kB, and {:.1} kB of signatures (four posts per seat)",
        kb((n * posts) as u64),
        kb((n * 4 * crate::sig::SIG_LEN) as u64)
    );
    println!(
        "release: {body} B per validator plus a {sig} B signature, verified in {:.2} ms; ciphertext {} B for an empty message",
        verify.as_secs_f64() * 1e3,
        ct.wire_len()
    );
}

#[test]
#[ignore]
fn measure_seat_n100() {
    measure_seat(100);
}

#[test]
#[ignore]
fn measure_seat_n1000() {
    measure_seat(1000);
}

#[test]
#[ignore]
fn measure_seat_n2000() {
    measure_seat(2000);
}
