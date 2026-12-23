//! Whole committees over loopback, each validator in a thread with the
//! same entry point as the process, and the file a validator keeps.
use pqtr_bft::codec::{decode, encode};
use pqtr_bft::msg::Msg;
use pqtr_bft::node::{Idle, Node};
use pqtr_bft::sim::{Members, Rng, Sim};
use pqtr_core::auth::{Address, PUBLIC};
use pqtr_core::{keccak, sig};
use pqtr_net::committee::{Committee, Timeouts, Validator, hex};
use pqtr_net::mesh::unix_ms;
use pqtr_net::report::Report;
use pqtr_net::rounds::{Party, Rounds, slot};
use pqtr_net::run::{Load, Program, run};
use pqtr_net::shape::Cut;
use pqtr_net::store::Store;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pqtr-net-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed(seat: usize) -> [u8; 32] {
    keccak(&[b"committee test", &[seat as u8]])
}

fn committee(n: usize, tweak: impl FnOnce(&mut Committee)) -> Committee {
    // Ports that were free a moment ago.
    let free: Vec<_> = (0..n)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let validator = |(seat, l): (usize, &TcpListener)| Validator {
        host: "here".into(),
        address: l.local_addr().unwrap(),
        region: 0,
        key: hex(&sig::keygen(&seed(seat)).0.bytes()),
    };
    let mut c = Committee {
        name: "test".into(),
        validators: free.iter().enumerate().map(validator).collect(),
        routes: vec![],
        protocol: serde_json::Value::Null,
        heights: 5,
        timeouts: Timeouts {
            propose: 2000,
            prevote: 1000,
            precommit: 1000,
            step: 1000,
            commit: 500,
        },
        record_prevotes: true,
        profile: None,
        cuts: vec![],
        silent: vec![],
        absent: vec![],
        start_ms: unix_ms(),
        gather_ms: 20_000,
        linger_ms: 20_000,
        limit_ms: 90_000,
    };
    tweak(&mut c);
    c
}

fn all(c: &Committee, dir: &Path) -> Vec<Report> {
    all_with(c, dir, |_| Load { item: 100 })
}

fn all_with<P: Program>(c: &Committee, dir: &Path, p: impl Fn(u32) -> P + Sync) -> Vec<Report> {
    let p = &p;
    std::thread::scope(|s| {
        let seats = (0..c.n()).filter(|s| !c.absent.contains(&(*s as u32)));
        let threads: Vec<_> = seats
            .map(|seat| {
                s.spawn(move || {
                    let seat = seat as u32;
                    run(c, seat, &seed(seat as usize), dir, p(seat)).unwrap()
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

fn agree(reports: &[Report]) {
    assert!(reports.iter().all(|r| r.finished && r.digest.is_some()));
    assert!(reports.iter().all(|r| r.digest == reports[0].digest));
    assert!(reports.iter().all(|r| r.evidence == 0 && r.garbage == 0));
}

#[test]
fn four_validators_decide_and_continue_from_their_files() {
    let dir = Dir::new("four");
    let mut c = committee(4, |_| ());
    let first = all(&c, &dir.0);
    agree(&first);
    assert!(first.iter().all(|r| r.gathered && r.restored == 0));
    // One validator's last write was interrupted.
    let path = dir.0.join("node-1.chain");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend([200, 0, 0, 0, 1, 2, 3]);
    std::fs::write(&path, bytes).unwrap();
    c.heights = 9;
    c.start_ms = unix_ms();
    let second = all(&c, &dir.0);
    agree(&second);
    assert!(second.iter().all(|r| r.restored >= 5));
}

#[test]
fn a_validator_that_was_away_catches_up() {
    // Seat 3 is cut off from the start, for longer than the others need to
    // go far beyond the heights it keeps messages for.
    let dir = Dir::new("away");
    let c = committee(4, |c| {
        c.cuts = vec![Cut {
            from_ms: 0,
            until_ms: 20_000,
            groups: vec![0, 0, 0, 1],
        }];
        c.gather_ms = 1000;
        c.heights = 12;
        c.linger_ms = 60_000;
    });
    let reports = all(&c, &dir.0);
    agree(&reports);
    let late = &reports[3];
    assert!(late.at_target.received["commit"].frames > 0);
    assert_eq!(reports.iter().filter(|r| r.gathered).count(), 0);
    // Everybody hears that the last one has finished: nobody sits out the
    // time it would wait for a validator that never does.
    let end = reports
        .iter()
        .flat_map(|r| r.heights.last())
        .map(|h| h.decided);
    assert!(end.fold(0.0, f64::max) < 50_000.0);
}

#[test]
fn one_absent_validator_of_four_does_not_stop_the_others() {
    let dir = Dir::new("absent");
    let c = committee(4, |c| {
        c.absent = vec![1];
        c.linger_ms = 1000;
    });
    let reports = all(&c, &dir.0);
    assert_eq!(reports.len(), 3);
    agree(&reports);
    assert!(reports[0].heights.iter().any(|h| h.round > 0));
}

/// A protocol of three rounds: everybody sends everybody a secret number,
/// then posts the sum of what it got, then posts the total.
async fn sums(party: Party, quiet: Option<u32>) -> (u64, Vec<u32>, usize) {
    let to = |to, kind| Address {
        session: [8; 32],
        kind,
        to,
        index: 0,
    };
    let (me, n) = (party.seat(), party.n() as u32);
    let number = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap());
    if quiet != Some(me) {
        for v in 0..n {
            let secret = u64::from(me * 100 + v);
            assert!(party.send(to(v, 0), secret.to_le_bytes().to_vec()));
            assert!(!party.send(to(v, 0), vec![]));
        }
    }
    let r = party.end_round().await;
    let mine: Vec<_> = party.received(r);
    assert!(
        mine.iter()
            .all(|m| m.address == to(me, 0) && party.readable(m, r))
    );
    let sum: u64 = mine.iter().map(|m| number(&m.body)).sum();
    assert!(party.send(to(PUBLIC, 1), sum.to_le_bytes().to_vec()));
    let r = party.end_round().await;
    let posts = party.received(r);
    assert!(
        posts
            .iter()
            .all(|m| m.address == to(PUBLIC, 1) && party.readable(m, r))
    );
    // What was read is evidence for anybody holding the sender's key: the
    // signature of the RATIFY that carried the root is on record.
    let keys = party.with_roots(|roots| roots.keys().to_vec());
    for (m, round) in mine
        .iter()
        .map(|m| (m, r - 1))
        .chain(posts.iter().map(|m| (m, r)))
    {
        let proof = party
            .with_roots(|roots| roots.proof(m.from, slot(round), &m.address, &m.body, &m.opening));
        assert!(proof.expect("a proof").verify(&keys[m.from as usize]));
    }
    let total = posts.iter().map(|m| number(&m.body)).sum();
    // A round in which nobody sends ends too.
    party.end_round().await;
    assert!(party.coin(r).is_some() && party.coin(r) != party.coin(r - 1));
    (total, posts.iter().map(|m| m.from).collect(), mine.len())
}

#[test]
fn a_protocol_in_rounds_with_private_messages() {
    for quiet in [None, Some(2)] {
        let dir = Dir::new(&format!("rounds-{}", quiet.is_some()));
        let c = committee(4, |c| c.heights = 1);
        let reports = all_with(&c, &dir.0, |seat| {
            let mut k = 0u64;
            let salt = move || {
                k += 1;
                keccak(&[&seed(seat as usize), &k.to_le_bytes()])
            };
            let party = Party::new(seat, c.keys().unwrap(), Box::new(salt));
            Rounds::new(party.clone(), sums(party, quiet))
        });
        agree(&reports);
        let senders: Vec<u64> = (0..4)
            .filter(|s| Some(*s) != quiet.map(u64::from))
            .collect();
        let total: u64 = senders.iter().map(|d| 4 * d * 100 + 6).sum();
        for r in &reports {
            // Rounds 0 to 2 end with blocks 2 to 4.
            assert_eq!((r.target, r.protocol["height"].as_u64()), (4, Some(4)));
            assert_eq!(
                r.protocol["result"],
                serde_json::json!([total, [0, 1, 2, 3], senders.len()])
            );
            let sent = r.at_target.received["private"].frames;
            assert_eq!(
                sent,
                senders.iter().filter(|s| **s != u64::from(r.seat)).count() as u64
            );
        }
    }
}

/// At every point of a run, what was stored is what is read back, and a
/// file cut anywhere gives an earlier state or this one.
#[test]
fn the_file_returns_what_was_stored() {
    let dir = Dir::new("store");
    let path = dir.0.join("chain");
    let members = Members::new(4, 1);
    let cfg = pqtr_bft::chain::Config::new([1; 32], members.equal().unwrap());
    let cfg = Arc::new(cfg);
    let mut sim = Sim::new(cfg.clone(), members, |_| Idle).unwrap();
    let mut rng = Rng(5);
    let (mut store, none) = Store::open(&path, &cfg).unwrap();
    assert!(none.is_none());
    sim.start();
    let mut states = vec![];
    for _ in 0..400 {
        let pending = sim.pending();
        if let Some((i, m)) = pending.get(rng.below(pending.len())).copied() {
            sim.deliver(i, m);
        } else {
            for m in 0..4 {
                let timers: Vec<_> = sim.timers[m].iter().copied().collect();
                timers.into_iter().for_each(|t| {
                    sim.timeout(m, t);
                });
            }
        }
        let d = sim.disk[0].clone().unwrap();
        let state = |d: &pqtr_bft::node::Durable| {
            let (key, public) = (sim.members.secret[0].clone(), sim.members.public[0].clone());
            let (node, out) = Node::restore(cfg.clone(), key, public, Idle, d.clone()).unwrap();
            let sent: Vec<_> = out.send.iter().flat_map(encode).collect();
            (
                node.chain().digest(node.chain().height()),
                encode(node.control()),
                sent,
            )
        };
        store.store(&d).unwrap();
        states.push(state(&d));
        if states.len() % 40 == 0 {
            let copy = dir.0.join("copy");
            std::fs::copy(&path, &copy).unwrap();
            let read = Store::open(&copy, &cfg).unwrap().1.unwrap();
            assert!(state(&read) == *states.last().unwrap());
            // Opening it wrote it anew.
            let read = Store::open(&copy, &cfg).unwrap().1.unwrap();
            assert!(state(&read) == *states.last().unwrap());
            let bytes = std::fs::read(&path).unwrap();
            std::fs::write(&copy, &bytes[..rng.below(bytes.len())]).unwrap();
            if let Some(d) = Store::open(&copy, &cfg).unwrap().1 {
                let s = state(&d);
                assert!(states.contains(&s));
            }
        }
    }
    assert!(sim.honest().next().unwrap().1.chain().height() >= 2);
    let _: Msg = decode(&encode(&sim.log[0].1)).unwrap();
}
