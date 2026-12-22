//! One validator's part in a run, from its committee file to its report.
use crate::committee::{Committee, Protocol, hex};
use crate::host::Host;
use crate::mesh::{Config, Mesh, unix_ms};
use crate::report::{Height, Report, Sum};
use crate::store::Store;
use pqtr_bft::chain::Chain;
use pqtr_bft::node::{App, Node};
use pqtr_core::sig;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Consensus alone: one item of a fixed size per block.
pub struct Load(pub usize);

impl App for Load {
    fn items(&mut self, chain: &Chain) -> Vec<Vec<u8>> {
        vec![vec![chain.height() as u8; self.0]]
    }
}

fn bad(e: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
}

fn say(event: &str, value: serde_json::Value) {
    println!(
        "{}",
        serde_json::json!({ "at": unix_ms(), "event": event, "value": value })
    );
}

/// Take part until the target height, then until the others have it too.
/// `dir` holds the validator's file; a second call with the same directory
/// continues where the first one stopped.
pub fn run(c: &Committee, seat: u32, seed: &[u8; 32], dir: &Path) -> io::Result<Report> {
    match &c.protocol {
        Protocol::Consensus { item } => run_with(c, seat, seed, dir, Load(*item)),
    }
}

fn run_with<A: App>(
    c: &Committee,
    seat: u32,
    seed: &[u8; 32],
    dir: &Path,
    app: A,
) -> io::Result<Report> {
    c.check().map_err(bad)?;
    let cfg = c.config().map_err(bad)?;
    let keys = c.keys().map_err(bad)?;
    let me = c
        .validators
        .get(seat as usize)
        .ok_or_else(|| bad("no such seat"))?;
    let (public, key) = sig::keygen(seed);
    if public.bytes() != keys[seat as usize].bytes() {
        return Err(bad("the key is not this seat's"));
    }
    let key = Arc::new(key);
    let mesh = Mesh::start(Config {
        network: c.instance(),
        seat,
        key: key.clone(),
        keys,
        listen: me.address,
        peers: c.addresses(seat),
        limits: c.limits(),
        shape: c.shape(seat),
    })?;
    let start = Instant::now();
    let clock = |at: Instant| {
        let since = at.saturating_duration_since(start).as_secs_f64() * 1e3;
        since + offset(c.start_ms, start)
    };
    let limit = start + Duration::from_millis(c.limit_ms);
    let (store, durable) = Store::open(&dir.join(format!("node-{seat}.chain")), &cfg)?;
    let mut host = Host::new(mesh, store, Duration::from_millis(1), cfg.late);

    // Wait for the links, so that the first height does not measure them,
    // and for the common start.
    let others = |c: &Committee| -> Vec<u32> {
        let there = |s: &u32| *s != seat && !c.absent.contains(s);
        (0..c.n() as u32).filter(there).collect()
    };
    let others = others(c);
    let gather = start + Duration::from_millis(c.gather_ms);
    let all_up = |h: &Host| others.iter().all(|p| h.mesh.is_up(*p));
    while !all_up(&host) && Instant::now() < gather || unix_ms() < c.start_ms {
        std::thread::sleep(Duration::from_millis(2));
    }
    let gathered = all_up(&host);
    let at_begin = Sum::now(&host);
    let restored = durable.as_ref().map_or(0, |d| d.chain.height());
    say(
        "begin",
        serde_json::json!({ "seat": seat, "gathered": gathered, "restored": restored }),
    );
    let mut report = Report {
        seat,
        host: me.host.clone(),
        restored,
        gathered,
        finished: false,
        heights: vec![],
        digest: None,
        at_target: at_begin.clone(),
        at_begin,
        at_exit: Sum::default(),
        peak_kib: None,
        refused: Default::default(),
        garbage: 0,
        evidence: 0,
    };
    if c.silent.contains(&seat) {
        // Links and nothing else, until the others have finished.
        while Instant::now() < limit
            && !others
                .iter()
                .all(|p| host.has_said_done(*p) || c.silent.contains(p))
        {
            host.idle(Instant::now() + Duration::from_millis(100));
        }
        host.mesh.linger(Duration::ZERO);
        return Ok(report.finish(&host, 0));
    }

    let (mut node, out) = match durable {
        Some(d) => Node::restore(cfg, key, public, app, d).map_err(bad)?,
        None => {
            let mut node = Node::new(cfg, key, public, app).map_err(bad)?;
            let out = node.start();
            (node, out)
        }
    };
    host.begin(&node, out)?;
    let mut began = node
        .control()
        .started
        .then(|| (node.height(), clock(Instant::now())));
    let mut decided = node.chain().height();
    let mut linger = None;
    let waits_for: Vec<u32> = others
        .into_iter()
        .filter(|p| !c.silent.contains(p))
        .collect();
    loop {
        let now = Instant::now();
        if now >= linger.unwrap_or(limit).min(limit) {
            break;
        }
        if linger.is_some() && waits_for.iter().all(|p| host.has_said_done(*p)) {
            break;
        }
        host.turn(&mut node, now + Duration::from_millis(100))?;
        let at = clock(Instant::now());
        while decided < node.chain().height() {
            decided += 1;
            let round = node.chain().at(decided).map_or(0, |d| d.commit.round);
            let h = Height {
                height: decided,
                round,
                began: began.filter(|b| b.0 == decided).map(|b| b.1),
                decided: at,
            };
            say("height", serde_json::to_value(h).unwrap_or_default());
            report.heights.push(h);
        }
        if node.control().started && began.is_none_or(|b| b.0 != node.height()) {
            began = Some((node.height(), at));
        }
        if linger.is_none() && decided >= c.heights {
            report.finished = true;
            report.at_target = Sum::now(&host);
            report.digest = node.chain().digest(c.heights).map(|d| hex(&d));
            host.say_done();
            linger = Some(Instant::now() + Duration::from_millis(c.linger_ms));
        }
    }
    host.mesh.linger(Duration::from_secs(1));
    let report = report.finish(&host, node.evidence.len());
    say(
        "end",
        serde_json::json!({ "seat": seat, "finished": report.finished }),
    );
    Ok(report)
}

/// Milliseconds from the start of the run to `at`, by this host's clock.
fn offset(start_ms: u64, at: Instant) -> f64 {
    let now = unix_ms() as f64 - start_ms as f64;
    now - at.elapsed().as_secs_f64() * 1e3
}
