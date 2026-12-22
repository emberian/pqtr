//! One validator's part in a run, from its committee file to its report.
use crate::committee::{Committee, hex};
use crate::host::Host;
use crate::mesh::{Config, Mesh, unix_ms};
use crate::report::{Height, Report, Sum};
use crate::rounds::{Party, Rounds};
use crate::store::Store;
use pqtr_bft::chain::Chain;
use pqtr_bft::node::{App, Node};
use pqtr_core::sig;
use serde_json::{Value, json};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// An application a process can run to an end.
pub trait Program: App {
    /// The height at which it had finished.
    fn finished(&self) -> Option<u64>;
    /// For the report.
    fn summary(&self) -> Value;
    /// Whose private messages the host sends.
    fn party(&self) -> Option<Party> {
        None
    }
}

/// Consensus alone: one item of a fixed size per block. As the protocol
/// field of a committee file: `{"consensus": {"item": 256}}`.
pub struct Load {
    pub item: usize,
}

impl App for Load {
    fn items(&mut self, chain: &Chain) -> Vec<Vec<u8>> {
        vec![vec![chain.height() as u8; self.item]]
    }
}

impl Program for Load {
    fn finished(&self) -> Option<u64> {
        Some(0)
    }
    fn summary(&self) -> Value {
        Value::Null
    }
}

impl Load {
    pub fn read(protocol: &Value) -> Option<Self> {
        let item = protocol.get("consensus")?.get("item")?.as_u64()?;
        Some(Self {
            item: usize::try_from(item).ok()?,
        })
    }
}

impl<T: serde::Serialize> Program for Rounds<T> {
    fn finished(&self) -> Option<u64> {
        self.result.as_ref().map(|r| r.0)
    }
    fn summary(&self) -> Value {
        let (posted, private) = Rounds::party(self).bytes();
        json!({
            "result": self.result.as_ref().map(|r| &r.1),
            "height": self.finished(),
            "posted": posted,
            "private": private,
        })
    }
    fn party(&self) -> Option<Party> {
        Some(Rounds::party(self).clone())
    }
}

fn bad(e: impl std::fmt::Debug) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}"))
}

fn say(event: &str, value: Value) {
    println!(
        "{}",
        json!({ "at": unix_ms(), "event": event, "value": value })
    );
}

/// Take part until the program has finished and the target height is
/// decided, then until the others are there too. `dir` holds the
/// validator's file; a second call with the same directory continues the
/// chain where the first one stopped. The program begins anew: what it held
/// in memory is gone.
pub fn run<P: Program>(
    c: &Committee,
    seat: u32,
    seed: &[u8; 32],
    dir: &Path,
    program: P,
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
    let offset = unix_ms() as f64 - c.start_ms as f64;
    // Milliseconds from the start of the run, by this host's clock.
    let clock = |at: Instant| at.saturating_duration_since(start).as_secs_f64() * 1e3 + offset;
    let limit = start + Duration::from_millis(c.limit_ms);
    let (store, durable) = Store::open(&dir.join(format!("node-{seat}.chain")), &cfg)?;
    let mut host = Host::new(mesh, store, Duration::from_millis(1), cfg.late);
    host.party = program.party();

    // Wait for the links, so that the first height does not measure them,
    // and for the common start.
    let there = |s: &u32| *s != seat && !c.absent.contains(s);
    let others: Vec<u32> = (0..c.n() as u32).filter(there).collect();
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
        json!({ "seat": seat, "gathered": gathered, "restored": restored }),
    );
    let mut report = Report {
        seat,
        host: me.host.clone(),
        restored,
        gathered,
        finished: false,
        heights: vec![],
        target: 0,
        digest: None,
        at_target: at_begin.clone(),
        at_begin,
        at_exit: Sum::default(),
        peak_kib: None,
        refused: Default::default(),
        garbage: 0,
        evidence: 0,
        protocol: Value::Null,
    };
    let speakers: Vec<u32> = others
        .into_iter()
        .filter(|p| !c.silent.contains(p))
        .collect();
    let all_done = |h: &Host| speakers.iter().all(|p| h.has_said_done(*p));
    if c.silent.contains(&seat) {
        // Links and nothing else, until the others have finished.
        while Instant::now() < limit && !all_done(&host) {
            host.idle(Instant::now() + Duration::from_millis(100));
        }
        host.mesh.linger(Duration::ZERO);
        return Ok(report.finish(&host, 0));
    }

    let (mut node, out) = match durable {
        Some(d) => Node::restore(cfg, key, public, program, d).map_err(bad)?,
        None => {
            let mut node = Node::new(cfg, key, public, program).map_err(bad)?;
            let out = node.start();
            (node, out)
        }
    };
    host.begin(&node, out)?;
    let started = node.control().started;
    let mut began = started.then(|| (node.height(), clock(Instant::now())));
    let mut decided = node.chain().height();
    let mut linger = None;
    loop {
        let now = Instant::now();
        if now >= linger.unwrap_or(limit).min(limit) || linger.is_some() && all_done(&host) {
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
        let target = node.app.finished().map(|h| h.max(c.heights));
        if linger.is_none()
            && let Some(target) = target.filter(|t| decided >= *t)
        {
            report.finished = true;
            report.target = target;
            report.at_target = Sum::now(&host);
            report.digest = node.chain().digest(target).map(|d| hex(&d));
            host.say_done();
            linger = Some(Instant::now() + Duration::from_millis(c.linger_ms));
        }
    }
    host.mesh.linger(Duration::from_secs(1));
    let mut report = report.finish(&host, node.evidence.len());
    report.protocol = node.app.summary();
    say("end", json!({ "seat": seat, "finished": report.finished }));
    Ok(report)
}
