//! Run one batch and print what it costs.
//!   pq-shuffle N M LAMBDA|LAYERSx signed|mac PARTS [fault]
//! LAMBDA is a proved target; "12x" runs 12 layers with no claim. The field
//! is GF(2^8) up to 255 validators and GF(2^10) above. With `fault`,
//! validator 1 publishes a wrong product in preprocessing: a failed check, a
//! dispute and a second attempt.
use pq_shuffle::{field::*, mint::*, net::Sent, online::*, prep::{self, Adversary, Deviation}, schedule::Schedule};
use pqtr_core::{Hash, sha3_256};
use std::time::Instant;

fn cpu() -> f64 {
    // SAFETY: getrusage fills the struct it is given.
    let u = unsafe {
        let mut u = std::mem::zeroed::<libc::rusage>();
        libc::getrusage(libc::RUSAGE_SELF, &mut u);
        u
    };
    let s = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    s(u.ru_utime) + s(u.ru_stime)
}

struct Clock(Instant, f64);
impl Clock {
    fn new() -> Self {
        Self(Instant::now(), cpu())
    }
    fn lap(&mut self, what: &str) {
        println!("  time {what:<28} wall {:>8.2} s   cpu {:>9.2} s", self.0.elapsed().as_secs_f64(), cpu() - self.1);
        *self = Self::new();
    }
}

fn line(what: &str, all: &[Sent], n: usize) {
    let max = all.iter().max_by_key(|s| s.total(n)).unwrap();
    let mean = all.iter().map(|s| s.total(n)).sum::<usize>() as f64 / n as f64;
    let mb = |x: usize| x as f64 / 1e6;
    println!(
        "  MB   {what:<10} total {:>8.3} (mean {:>8.3})  values {:>8.3}  sealing {:>7.3}  paths {:>7.3}  macs {:>6.3}  board values {:>7.3}  roots {:>7.3}",
        mb(max.total(n)),
        mean / 1e6,
        mb(max.values),
        mb(max.sealing),
        mb(max.paths),
        mb(max.macs),
        mb((n - 1) * max.board_values),
        mb((n - 1) * max.board_roots),
    );
}

fn bench<F: Gf>(n: usize, m: usize, schedule: Schedule, auth: Auth, parts: usize, fault: bool) {
    let t = (n - 1) / 3;
    let cfg = Config { n, t, item_bits: 256, schedule, auth, parts };
    let claim = schedule.proved.map_or("no claim".into(), |l| format!("proved 2^-{l}"));
    println!("n = {n}, t = {t}, M = {m}, 32-byte items, GF(2^{}), {} layers ({claim}), {auth:?}, {parts} part(s)", F::W, schedule.layers);
    let acts = if fault { vec![(1, Deviation::Wrong(prep::PRODUCT_VALUES))] } else { vec![] };
    let adv = Adversary { acts };
    let mut clock = Clock::new();
    let mut c = Committee::<F>::new(cfg, b"bench", &[42; 32], &adv).expect("t bounds the corrupt");
    clock.lap("setup and preprocessing");
    for a in c.report.attempts.iter().flatten().filter(|a| !a.blamed.is_empty()) {
        println!("  an attempt failed (disputed: {}) and excluded {:?}", a.disputed, a.blamed);
    }
    let keys: Vec<Hash> = (0..m as u64).map(|i| sha3_256(&[b"key", &i.to_le_bytes()])).collect();
    let all = pq_shuffle::par::map(m, |i| Sender::new(i as u32, &sha3_256(&[b"buyer", &(i as u64).to_le_bytes()])));
    clock.lap("senders' keys");
    let pairs: Vec<(&Sender, &Request)> = all.iter().map(|x| (&x.0, &x.1)).collect();
    let got = c.masks(&pairs, &HONEST).unwrap();
    clock.lap("masks, sealed and opened");
    let session = c.session;
    let inputs: Vec<Input> = all
        .into_iter()
        .zip(&keys)
        .zip(got)
        .map(|(((s, _), k), g)| s.input::<F>(&cfg, &session, &to_item::<F>(k), &g).unwrap())
        .collect();
    clock.lap("senders' inputs");
    let closed = c.close(&inputs);
    clock.lap("close (signatures)");
    let out = closed.mix(Beacon::Opened, &HONEST).ok().unwrap();
    clock.lap("mix");
    let mut list: Vec<Hash> = out.items.iter().map(|x| from_item::<F>(x).unwrap()).collect();
    let moved = list.iter().zip(&keys).filter(|(a, b)| a != b).count();
    list.sort_unstable();
    let mut want = keys;
    want.sort_unstable();
    assert_eq!(list, want, "every key is listed once");
    let r = &out.report;
    println!("  output is a permutation of the inputs; {moved} of {m} moved");
    line("setup", &r.setup, n);
    line("prep", &r.prep, n);
    line("masks", &r.masks, n);
    line("online", &r.online, n);
    let (vk, sk) = pqtr_core::sig::keygen(&[1; 32]);
    let sig = sk.sign(b"bench", &[2; 32]);
    let start = Instant::now();
    assert!((0..200).all(|_| vk.verify(b"bench", &[2; 32], &sig)));
    println!("  one ML-DSA-65 verification: {:.0} us (each root is verified once in this process, by every validator in a deployment)", start.elapsed().as_secs_f64() * 5e3);
    println!("  rounds: preprocessing {} (one of private messages), masks 1, online {} message steps", pq_shuffle::prep::ROUNDS, r.steps);
    println!("  chain, posted by all senders: {:.3} MB", r.chain as f64 / 1e6);
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [n, m, layers, auth, parts, rest @ ..] = &a[..] else {
        eprintln!("usage: pq-shuffle N M LAMBDA|LAYERSx signed|mac PARTS [fault]");
        std::process::exit(2);
    };
    let (n, m): (usize, usize) = (n.parse().unwrap(), m.parse().unwrap());
    let schedule = match layers.strip_suffix('x') {
        Some(l) => Schedule::custom(m, l.parse().unwrap()),
        None => Schedule::proved(m, layers.parse().unwrap()).expect("a size and target with a proved layer count"),
    };
    let auth = if auth == "mac" { Auth::Mac } else { Auth::Signed };
    let parts = parts.parse().unwrap();
    let fault = rest.first().is_some_and(|f| f == "fault");
    if n < 256 {
        bench::<G8>(n, m, schedule, auth, parts, fault)
    } else {
        bench::<G10>(n, m, schedule, auth, parts, fault)
    }
}
