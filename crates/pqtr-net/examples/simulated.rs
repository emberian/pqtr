//! What a validator receives per height when the simulator of `pqtr-bft`
//! plays the committee in one program: the figures to hold a run over the
//! network against.
//!
//! `cargo run --release -p pqtr-net --example simulated -- N HEIGHTS ITEM`
use pqtr_bft::chain::{Chain, Config};
use pqtr_bft::node::App;
use pqtr_bft::sim::{Members, Rng, Sim};

struct Load(usize);

impl App for Load {
    fn items(&mut self, _: &Chain) -> Vec<Vec<u8>> {
        vec![vec![0; self.0]]
    }
}

fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .filter_map(|a| a.parse().ok())
        .collect();
    let [n, heights, item] = args[..] else {
        panic!("N HEIGHTS ITEM");
    };
    let members = Members::new(n, 1);
    let cfg = Config::new([1; 32], members.equal().expect("a member"));
    let mut sim = Sim::new(cfg.into(), members, |_| Load(item)).expect("one roster");
    let begin = std::time::Instant::now();
    sim.start();
    let target = heights as u64;
    let done = |s: &Sim<Load>| s.honest().all(|(_, n)| n.chain().height() >= target);
    sim.run(&mut Rng(1), 3, u64::MAX / 2, done)
        .expect("progress");
    let mean = |f: fn(&pqtr_bft::sim::Traffic) -> usize| {
        sim.received.iter().map(f).sum::<usize>() / n / heights
    };
    println!(
        "n={n} heights={heights} per validator and height: proposal={} vote={} ratify={} commit={} cpu_ms={:.1}",
        mean(|t| t.blocks),
        mean(|t| t.votes),
        mean(|t| t.ratifies),
        mean(|t| t.commits),
        begin.elapsed().as_secs_f64() * 1e3 / (n * heights) as f64,
    );
}
