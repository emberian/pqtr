//! A session among separate validators over TCP on loopback, each with its
//! own secrets, and what they hold in the end.
use bitslot_keygen::node::{check, program};
use pqtr_core::{keccak, sig};
use pqtr_net::committee::{Committee, Timeouts, Validator, hex};
use pqtr_net::mesh::unix_ms;
use pqtr_net::run::run;
use std::net::TcpListener;

const N: usize = 13;

fn seed(seat: usize) -> [u8; 32] {
    keccak(&[b"bitslot party test", &[seat as u8]])
}

fn generate(name: &str, keys: usize, silent: Vec<u32>) {
    let free: Vec<_> = (0..N)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let validator = |(seat, l): (usize, &TcpListener)| Validator {
        host: "here".into(),
        address: l.local_addr().unwrap(),
        region: 0,
        key: hex(&sig::keygen(&seed(seat)).0.bytes()),
    };
    let c = Committee {
        name: name.into(),
        validators: free.iter().enumerate().map(validator).collect(),
        routes: vec![],
        protocol: serde_json::json!({ "bitslot": { "keys": keys } }),
        heights: 1,
        timeouts: Timeouts {
            propose: 3000,
            prevote: 1500,
            precommit: 1500,
            step: 1500,
            commit: 1500,
        },
        record_prevotes: true,
        profile: None,
        cuts: vec![],
        silent: silent.clone(),
        absent: vec![],
        start_ms: unix_ms(),
        gather_ms: 30_000,
        linger_ms: 30_000,
        limit_ms: 150_000,
    };
    drop(free);
    let dir = std::env::temp_dir().join(format!("bitslot-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (c, at) = (&c, &dir);
    let reports: Vec<_> = std::thread::scope(|s| {
        let one = |seat: usize| {
            s.spawn(move || {
                let p = program(c, seat as u32).unwrap();
                run(c, seat as u32, &seed(seat), at, p).unwrap()
            })
        };
        let all: Vec<_> = (0..N).map(one).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    let active = reports.iter().filter(|r| !silent.contains(&r.seat));
    let outcomes: Vec<_> = active
        .map(|r| (r.seat as usize, r.protocol["result"].clone()))
        .collect();
    for (seat, o) in &outcomes {
        assert_eq!(o["error"], serde_json::Value::Null, "seat {seat}");
        assert_eq!(o["rejected"], serde_json::json!(silent), "seat {seat}");
        assert_eq!(o["blamed"], serde_json::json!([]), "seat {seat}");
    }
    assert_eq!(check(N, &outcomes), Ok(N - silent.len()));
    if silent.is_empty() {
        let bytes = bitslot_keygen::batch_bytes(N, keys);
        let first = &outcomes[0].1;
        assert_eq!(first["posted"].as_u64(), Some(bytes.posted as u64));
        assert_eq!(first["private"].as_u64(), Some(bytes.private as u64));
    }
}

#[test]
fn bitslot_party_honest() {
    generate("honest", 1, vec![]);
}

#[test]
fn bitslot_party_stripes() {
    generate("stripes", 8, vec![]);
}

/// The silent one deals nothing and its slices never come: with stripes
/// everybody goes back to the openings.
#[test]
fn bitslot_party_silent() {
    generate("silent", 1, vec![4]);
    generate("silent-stripes", 8, vec![12]);
}
