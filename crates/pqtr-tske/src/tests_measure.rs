//! Traffic and time of an honest generation and release. Ignored by default:
//! run one at a time, e.g.
//! `cargo test --release -p pqtr-tske measure_n16 -- --ignored --nocapture`.
use crate::dkg::Phase;
use crate::kem::*;
use crate::params::*;
use crate::release::*;
use crate::sim::*;
use crate::tests::*;
use pqtr_core::keccak;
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
        "worst-case key norm {:.0} of capacity {NOISE_CAP}",
        inflation_bound(c, setup.f)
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

/// Run at most once per session: about 2 GB of memory.
#[test]
#[ignore]
fn measure_n2000() {
    measure(2000, Some(34), 1);
}
