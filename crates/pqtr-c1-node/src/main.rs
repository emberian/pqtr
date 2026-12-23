//! One seat of a C1 committee per process, over the authenticated links of `pqtr-net`.
//!
//! ```text
//! c1-node setup <spec.json> <dir>                   committee.json and a key file per seat
//! c1-node run <committee.json> <seat> <key> <dir>   take part; writes <dir>/seat-<i>.report.json
//! c1-node check <dir>                               the seats' reports agree
//! ```
//!
//! The committee file is `pqtr_net::committee::Committee`; its `protocol` field holds
//! `{"c1": Protocol}`. The key file holds what the trusted setup gives one seat
//! (`pqtr_c1::msg::SeatSecrets`); `setup` makes all of them from one random seed, as the crate's
//! `trusted_setup` does, and so sees every seat's keys (README.md says this). At its first start
//! a seat moves the pairwise roots into its store and rewrites the key file without them
//! (`drop_roots`): the envelope-key ratchets then live only in the store, at the index reached.
#![forbid(unsafe_code)]

mod node;

use pqtr_c1::msg::SeatSecrets;
use pqtr_net::committee::{Committee, hex, unhex};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

/// What runs on the chain: the parameters of one C1 run.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protocol {
    /// `P-R4096-N4`, `P-R4096-N7`, `P-R4096` or `P-R4096-N2000`.
    pub profile: String,
    /// The heights whose release is measured: 1 to `heights`. Consensus runs `extra` more, so
    /// that the keys of the last ones reach the chain.
    pub heights: u64,
    pub extra: u64,
    /// `chain::ChainParams`.
    pub round: u64,
    pub stock: u64,
    pub open_per_block: u64,
    pub retry: u64,
    /// The retransmission interval (`Validator::on_tick`).
    pub tick_ms: u64,
    /// Length of one round of the key generation, which runs in synchronous rounds before the
    /// first block.
    pub dkg_round_ms: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct KeyFile {
    pub(crate) seat: usize,
    pub(crate) sig_seed: String,
    pub(crate) pair_out: Vec<String>,
    pub(crate) pair_in: Vec<String>,
}

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
}

fn h32(s: &str) -> io::Result<[u8; 32]> {
    unhex(s)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid("not 32 bytes in hex"))
}

pub fn read_secrets(path: &Path) -> io::Result<SeatSecrets> {
    let k: KeyFile = serde_json::from_slice(&std::fs::read(path)?)?;
    Ok(SeatSecrets {
        index: k.seat,
        sig_seed: h32(&k.sig_seed)?,
        pair_out: k
            .pair_out
            .iter()
            .map(|s| h32(s))
            .collect::<Result<_, _>>()?,
        pair_in: k.pair_in.iter().map(|s| h32(s)).collect::<Result<_, _>>()?,
    })
}

/// Rewrite the key file without the pairwise roots, once the seat's store holds the ratchets
/// they started (`Validator::ingest_keys`): the old contents are scrubbed as a store scrubs a
/// replaced record (`pqtr_core::durable::replace_file`). The file keeps the seat and its
/// signing seed.
pub fn drop_roots(path: &Path, s: &SeatSecrets) -> io::Result<()> {
    let k = KeyFile {
        seat: s.index,
        sig_seed: hex(&s.sig_seed),
        pair_out: vec![],
        pair_in: vec![],
    };
    pqtr_core::durable::replace_file(path, &serde_json::to_vec(&k)?)
}

pub fn read_committee(path: &Path) -> io::Result<Committee> {
    let c: Committee = serde_json::from_slice(&std::fs::read(path)?)?;
    c.check().map_err(invalid)?;
    Ok(c)
}

pub fn protocol(c: &Committee) -> io::Result<Protocol> {
    let p = c
        .protocol
        .get("c1")
        .ok_or_else(|| invalid("not a C1 committee"))?;
    serde_json::from_value(p.clone()).map_err(invalid)
}

/// `committee.json` with every seat's verification key, and `seat-<i>.key` (mode 0600) with
/// that seat's part of the trusted setup, all from one fresh seed.
fn setup(spec: &Path, dir: &Path) -> io::Result<()> {
    let mut c = read_committee(spec)?;
    protocol(&c)?;
    std::fs::create_dir_all(dir)?;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(invalid)?;
    let n = c.n();
    let roster = SeatSecrets::roster(n, &seed);
    for (i, v) in c.validators.iter_mut().enumerate() {
        v.key = hex(&roster.vks[i].bytes());
        let s = SeatSecrets::derive(n, &seed, i);
        let k = KeyFile {
            seat: i,
            sig_seed: hex(&s.sig_seed),
            pair_out: s.pair_out.iter().map(|x| hex(x)).collect(),
            pair_in: s.pair_in.iter().map(|x| hex(x)).collect(),
        };
        let mut options = std::fs::OpenOptions::new();
        let options = options.write(true).create_new(true).mode(0o600);
        options
            .open(dir.join(format!("seat-{i}.key")))?
            .write_all(&serde_json::to_vec(&k)?)?;
    }
    std::fs::write(dir.join("committee.json"), serde_json::to_vec_pretty(&c)?)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["setup", spec, dir] => setup(Path::new(spec), Path::new(dir)).map(|()| true),
        ["run", committee, seat, key, dir] => node::run(
            Path::new(committee),
            seat.parse().map_err(invalid).unwrap_or(usize::MAX),
            Path::new(key),
            Path::new(dir),
        ),
        ["check", dir] => node::check(Path::new(dir)).map(|summary| {
            println!("{summary}");
            true
        }),
        _ => Err(invalid(
            "setup SPEC DIR | run COMMITTEE SEAT KEY DIR | check DIR",
        )),
    };
    match done {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(3),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
