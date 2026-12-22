//! The file every process of a run reads: who the validators are, where
//! they listen, the parameters of consensus and of the protocol, and what
//! the links between them are made to look like.
use crate::mesh::Limits;
use crate::shape::{Cut, Link, Shape};
use pqtr_bft::chain::{Config, Waits};
use pqtr_bft::roster::Roster;
use pqtr_core::{Hash, keccak, sig};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Milliseconds: base + round * step.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    pub propose: u64,
    pub prevote: u64,
    pub precommit: u64,
    pub step: u64,
    /// How long a decided height waits for its RATIFYs.
    pub commit: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validator {
    /// Its host's name in the run, for [Route] and the profile.
    pub host: String,
    pub address: SocketAddr,
    /// Index into [Profile::regions].
    #[serde(default)]
    pub region: usize,
    /// ML-DSA-65 public key in hex. `setup` fills it in.
    #[serde(default)]
    pub key: String,
}

/// Validators on `from` reach `seat` at another address: a tunnel's end.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub from: String,
    pub seat: u32,
    pub address: SocketAddr,
}

/// Emulated links between regions.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub regions: Vec<String>,
    /// One way, in milliseconds, from region to region.
    pub one_way_ms: Vec<Vec<f64>>,
    /// Up to this fraction of the delay is added to each frame.
    pub jitter: f64,
    /// Loss probability of a packet.
    pub loss: f64,
    pub uplink_mbit: Option<f64>,
}

/// What runs on the chain.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Protocol {
    /// Blocks with one item of this many bytes.
    Consensus { item: usize },
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Committee {
    pub name: String,
    pub validators: Vec<Validator>,
    #[serde(default)]
    pub routes: Vec<Route>,
    pub protocol: Protocol,
    /// The run ends when this many heights are decided.
    pub heights: u64,
    pub timeouts: Timeouts,
    /// Blocks record prevotes too.
    #[serde(default = "yes")]
    pub record_prevotes: bool,
    #[serde(default)]
    pub profile: Option<Profile>,
    #[serde(default)]
    pub cuts: Vec<Cut>,
    /// Seats whose process holds its links and says nothing.
    #[serde(default)]
    pub silent: Vec<u32>,
    /// Seats without a process.
    #[serde(default)]
    pub absent: Vec<u32>,
    /// The start of the run: times of cuts and of the log count from here.
    #[serde(default)]
    pub start_ms: u64,
    /// How long a node waits for all links before it begins without them.
    pub gather_ms: u64,
    /// How long a node that has finished waits for the others.
    pub linger_ms: u64,
    /// A node that has not finished by then gives up.
    pub limit_ms: u64,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || s.len() % 2 != 0 {
        return None;
    }
    let pair = |i: usize| u8::from_str_radix(&s[i..i + 2], 16).ok();
    (0..s.len()).step_by(2).map(pair).collect()
}

impl Committee {
    pub fn n(&self) -> usize {
        self.validators.len()
    }

    pub fn keys(&self) -> Result<Vec<sig::VerifyKey>, String> {
        let key = |v: &Validator| {
            let bytes = unhex(&v.key)?.try_into().ok()?;
            sig::VerifyKey::from_bytes(&bytes)
        };
        let all = self.validators.iter().enumerate();
        all.map(|(i, v)| key(v).ok_or(format!("seat {i}: not a key")))
            .collect()
    }

    /// Check what the types do not say.
    pub fn check(&self) -> Result<(), String> {
        let n = self.n();
        let seats = self.silent.iter().chain(&self.absent);
        if seats
            .chain(self.routes.iter().map(|r| &r.seat))
            .any(|s| *s as usize >= n)
        {
            return Err("a seat that does not exist".into());
        }
        if self.cuts.iter().any(|c| c.groups.len() != n) {
            return Err("a cut must give every seat a group".into());
        }
        if let Some(p) = &self.profile {
            let k = p.regions.len();
            let square = p.one_way_ms.len() == k && p.one_way_ms.iter().all(|r| r.len() == k);
            if !square || self.validators.iter().any(|v| v.region >= k) {
                return Err("the profile's delays do not fit its regions".into());
            }
        }
        Ok(())
    }

    /// Names the committee and its parameters.
    pub fn instance(&self) -> Hash {
        let mut key = keccak(&[b"pqtr/net/v1/committee", self.name.as_bytes()]);
        for v in &self.validators {
            key = keccak(&[&key, v.key.as_bytes()]);
        }
        key
    }

    pub fn config(&self) -> Result<Arc<Config>, String> {
        let members = self.keys()?.into_iter().map(|k| (k, 1)).collect();
        let roster = Roster::new(members, None).map_err(|e| format!("{e:?}"))?;
        let mut cfg = Config::new(self.instance(), Arc::new(roster));
        let t = self.timeouts;
        cfg.waits = Waits {
            propose: t.propose,
            prevote: t.prevote,
            precommit: t.precommit,
            step: t.step,
            commit: Some(t.commit),
        };
        cfg.record_prevotes = self.record_prevotes;
        Ok(Arc::new(cfg))
    }

    /// Where `seat` dials each validator.
    pub fn addresses(&self, seat: u32) -> Vec<Option<SocketAddr>> {
        let host = &self.validators[seat as usize].host;
        let at = |s: u32| {
            let route = self.routes.iter().find(|r| r.seat == s && r.from == *host);
            route.map_or(self.validators[s as usize].address, |r| r.address)
        };
        let there = |s: u32| (!self.absent.contains(&s)).then(|| at(s));
        (0..self.n() as u32).map(there).collect()
    }

    pub fn shape(&self, seat: u32) -> Shape {
        let from = self.validators[seat as usize].region;
        let links = self.profile.as_ref().map_or(vec![], |p| {
            let link = |v: &Validator| {
                let delay_ms = p.one_way_ms[from][v.region];
                Link {
                    delay_ms,
                    jitter_ms: delay_ms * p.jitter,
                    loss: p.loss,
                }
            };
            self.validators.iter().map(link).collect()
        });
        Shape {
            links,
            uplink_mbit: self.profile.as_ref().and_then(|p| p.uplink_mbit),
            cuts: self.cuts.clone(),
            start_ms: self.start_ms,
        }
    }

    /// Queues that hold a few of this committee's largest messages: a block
    /// that records three votes of everybody, twice over for a commit.
    pub fn limits(&self) -> Limits {
        let block = 5 * self.n() * 4096;
        Limits {
            outgoing: (8 * block).max(8 << 20),
            incoming: (4 * block).max(4 << 20),
            silence: Duration::from_secs(10),
            ..Limits::default()
        }
    }
}
