//! What a node writes down: a line per event while it runs, and one file
//! at the end.
use crate::host::{Host, NAMES};
use crate::mesh::{Counters, Flow};
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// CPU time of this process in milliseconds, all threads.
pub fn cpu_ms() -> f64 {
    let t = clock_gettime(ClockId::ProcessCPUTime);
    t.tv_sec as f64 * 1e3 + t.tv_nsec as f64 / 1e6
}

/// The most memory this process has held, in KiB, where the system tells.
fn peak_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// One validator's traffic with everybody, up to one moment.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sum {
    pub cpu_ms: f64,
    pub sent: BTreeMap<String, Flow>,
    pub received: BTreeMap<String, Flow>,
    pub wire_sent: u64,
    pub wire_received: u64,
    pub heartbeats: u64,
    pub connections: u64,
    pub lost: u64,
    pub full: u64,
    pub violations: u64,
    pub stored_bytes: u64,
    pub syncs: u64,
}

impl Sum {
    pub fn now(host: &Host) -> Self {
        let mut s = Self {
            cpu_ms: cpu_ms(),
            stored_bytes: host.store().written,
            syncs: host.store().syncs,
            ..Self::default()
        };
        let add = |to: &mut BTreeMap<String, Flow>, from: &[Flow]| {
            for (name, flow) in NAMES.iter().zip(from).filter(|(_, f)| f.frames > 0) {
                let at = to.entry((*name).to_owned()).or_default();
                *at = at.plus(*flow);
            }
        };
        for c in &host.mesh.counters() {
            let Counters { sent, received, .. } = c;
            add(&mut s.sent, sent);
            add(&mut s.received, received);
            s.wire_sent += c.wire_sent;
            s.wire_received += c.wire_received;
            s.heartbeats += c.heartbeats;
            s.connections += c.connections;
            s.lost += c.lost;
            s.full += c.full;
            s.violations += c.violations;
        }
        s
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Height {
    pub height: u64,
    /// The round it was decided in.
    pub round: u32,
    /// Milliseconds since the start of the run. A height that arrived as a
    /// commit has no beginning here.
    pub began: Option<f64>,
    pub decided: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub seat: u32,
    pub host: String,
    /// The chain's height when this process began: not 0 after a restart.
    pub restored: u64,
    /// All expected links stood at the beginning.
    pub gathered: bool,
    /// The target height was reached within the limit.
    pub finished: bool,
    pub heights: Vec<Height>,
    /// The height at which this node had finished, and the chain's digest
    /// there.
    pub target: u64,
    pub digest: Option<String>,
    /// Before the first height, at the target height, at the exit.
    pub at_begin: Sum,
    pub at_target: Sum,
    pub at_exit: Sum,
    pub peak_kib: Option<u64>,
    pub refused: BTreeMap<String, u64>,
    pub garbage: u64,
    pub evidence: usize,
    /// What the protocol says of itself.
    pub protocol: serde_json::Value,
}

impl Report {
    pub fn finish(mut self, host: &Host, evidence: usize) -> Self {
        self.at_exit = Sum::now(host);
        self.peak_kib = peak_kib();
        self.refused = host.refused.clone();
        self.garbage = host.garbage;
        self.evidence = evidence;
        self
    }
}
