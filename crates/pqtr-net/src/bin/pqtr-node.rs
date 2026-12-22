//! One validator, and the keys for a committee of them.
//!
//! ```text
//! pqtr-node setup <spec.json> <dir>              committee.json and a key per seat
//! pqtr-node run <committee.json> <seat> <key> <dir>
//! ```
#![forbid(unsafe_code)]
use pqtr_core::sig;
use pqtr_net::committee::{Committee, hex, unhex};
use pqtr_net::run::run;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
}

fn read(path: &Path) -> io::Result<Committee> {
    let c: Committee = serde_json::from_slice(&std::fs::read(path)?)?;
    c.check().map_err(invalid)?;
    Ok(c)
}

fn setup(spec: &Path, dir: &Path) -> io::Result<()> {
    let mut c = read(spec)?;
    std::fs::create_dir_all(dir)?;
    for (seat, v) in c.validators.iter_mut().enumerate() {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(invalid)?;
        v.key = hex(&sig::keygen(&seed).0.bytes());
        let mut options = std::fs::OpenOptions::new();
        let options = options.write(true).create_new(true).mode(0o600);
        let path = dir.join(format!("node-{seat}.key"));
        writeln!(options.open(path)?, "{}", hex(&seed))?;
    }
    std::fs::write(dir.join("committee.json"), serde_json::to_vec(&c)?)
}

fn take_part(committee: &Path, seat: u32, key: &Path, dir: &Path) -> io::Result<bool> {
    let c = read(committee)?;
    let seed = std::fs::read_to_string(key)?;
    let seed = unhex(seed.trim()).and_then(|s| s.try_into().ok());
    let seed = seed.ok_or_else(|| invalid("the key file does not hold 32 bytes in hex"))?;
    let report = run(&c, seat, &seed, dir)?;
    // A process that was killed left none; one that came back adds another.
    let life = if report.restored == 0 { "a" } else { "b" };
    let path = dir.join(format!("node-{seat}.{life}.report.json"));
    std::fs::write(path, serde_json::to_vec(&report)?)?;
    Ok(report.finished || c.silent.contains(&seat))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let path = PathBuf::from;
    let done = match args[..] {
        ["setup", spec, dir] => setup(&path(spec), &path(dir)).map(|()| true),
        ["run", committee, seat, key, dir] => seat
            .parse()
            .map_err(invalid)
            .and_then(|s| take_part(&path(committee), s, &path(key), &path(dir))),
        _ => Err(invalid(
            "pqtr-node setup SPEC DIR | run COMMITTEE SEAT KEY DIR",
        )),
    };
    match done {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(3),
        Err(e) => {
            eprintln!("pqtr-node: {e}");
            ExitCode::FAILURE
        }
    }
}
