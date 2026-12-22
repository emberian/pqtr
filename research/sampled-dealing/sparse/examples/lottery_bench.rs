//! Sizes and times of the hash-based lottery. Run: cargo run --release -p sparse --example lottery_bench
use pqtr_core::keccak;
use sparse::lottery::{ONE_TIME_SIG_BYTES, Params, keygen, wins};
use std::time::Instant;

fn main() {
    let start = Instant::now();
    let mut x = [0u8; 32];
    for _ in 0..1_000_000 {
        x = keccak(&[b"rate", &x]);
    }
    let per_hash = start.elapsed().as_secs_f64() / 1e6;
    println!(
        "Keccak-256 of a short input: {:.0} ns (single thread)",
        per_hash * 1e9
    );
    println!(
        "indices | keygen | per index | evaluate + sign | verify ticket + signature | ticket B | ticket + signature B"
    );
    for log in [8u32, 10, 12, 14] {
        let params = Params {
            indices: 1 << log,
            iterations: 1,
        };
        let t = Instant::now();
        let (pk, mut sk) = keygen(keccak(&[b"bench", &log.to_le_bytes()]), params);
        let gen_s = t.elapsed().as_secs_f64();
        sk.update_to(params.indices / 2);
        let digest = keccak(&[b"root"]);
        let reps = 200;
        let t = Instant::now();
        let mut out = None;
        for _ in 0..reps {
            out = Some((sk.evaluate(0), sk.sign(&digest)));
        }
        let eval_s = t.elapsed().as_secs_f64() / reps as f64;
        let (ticket, sig) = out.unwrap();
        let t = Instant::now();
        for _ in 0..reps {
            assert!(pk.verify_ticket(&ticket) && pk.verify_signature(&ticket, &digest, &sig));
            std::hint::black_box(ticket.value(b"beacon"));
        }
        let verify_s = t.elapsed().as_secs_f64() / reps as f64;
        println!(
            "2^{log:<5} | {:>7.2} s | {:>6.1} us | {:>12.2} ms | {:>22.2} ms | {:>8} | {:>8}",
            gen_s,
            gen_s / params.indices as f64 * 1e6,
            eval_s * 1e3,
            verify_s * 1e3,
            ticket.bytes(),
            ticket.bytes() + ONE_TIME_SIG_BYTES
        );
    }
    println!(
        "extrapolated key generation (linear in the indices): 2^18 indices {:.0} s, 2^23 indices {:.1} h; of which the lottery chain and tree are 3 hashes per index ({:.2} s at 2^18) and the one-time keys the rest",
        1085.0 * per_hash * (1u64 << 18) as f64,
        1085.0 * per_hash * (1u64 << 23) as f64 / 3600.0,
        3.0 * per_hash * (1u64 << 18) as f64
    );
    println!(
        "ticket bytes at 2^18 indices: {}; with the one-time signature: {}",
        4 + 1 + 32 + 64 + 4 + 32 * 18,
        4 + 1 + 32 + 64 + 4 + 32 * 18 + ONE_TIME_SIG_BYTES
    );
    // Self-selection: 4,000 validators, each wins with probability 400 / 4,000.
    let params = Params {
        indices: 2,
        iterations: 1,
    };
    let t = Instant::now();
    let winners = (0..4000u32)
        .filter(|v| {
            wins(
                &keygen(keccak(&[b"sel", &v.to_le_bytes()]), params)
                    .1
                    .evaluate(0)
                    .value(b"beacon"),
                400,
                4000,
            )
        })
        .count();
    println!(
        "self-selection among 4,000 validators at probability 1/10: {winners} winners ({:.2} s including 4,000 two-index key generations)",
        t.elapsed().as_secs_f64()
    );
}
