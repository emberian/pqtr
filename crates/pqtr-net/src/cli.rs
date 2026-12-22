//! The command line of a node program. A protocol crate's binary calls
//! [main] with a function that makes its program from the committee file.
//!
//! ```text
//! NODE setup <spec.json> <dir>                 committee.json, and a key per seat
//! NODE run <committee.json> <seat> <key> <dir>
//! ```
use crate::committee::{Committee, hex, unhex};
use crate::run::{Program, run};
use pqtr_core::sig;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

fn invalid(e: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
}

pub fn read(path: &Path) -> io::Result<Committee> {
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

fn take_part<P: Program>(
    [committee, seat, key, dir]: [&str; 4],
    program: impl FnOnce(&Committee, u32) -> Result<P, String>,
) -> io::Result<bool> {
    let c = read(Path::new(committee))?;
    let seat: u32 = seat.parse().map_err(invalid)?;
    let seed = std::fs::read_to_string(key)?;
    let seed = unhex(seed.trim()).and_then(|s| s.try_into().ok());
    let seed = seed.ok_or_else(|| invalid("the key file does not hold 32 bytes in hex"))?;
    let program = program(&c, seat).map_err(invalid)?;
    let dir = Path::new(dir);
    let report = run(&c, seat, &seed, dir, program)?;
    // A process that was killed left none; the one after it adds its own.
    let life = if report.restored == 0 { "a" } else { "b" };
    let path = dir.join(format!("node-{seat}.{life}.report.json"));
    std::fs::write(path, serde_json::to_vec(&report)?)?;
    Ok(report.finished || c.silent.contains(&seat))
}

pub fn main<P: Program>(program: impl FnOnce(&Committee, u32) -> Result<P, String>) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["setup", spec, dir] => setup(Path::new(spec), Path::new(dir)).map(|()| true),
        ["run", committee, seat, key, dir] => take_part([committee, seat, key, dir], program),
        _ => Err(invalid("setup SPEC DIR | run COMMITTEE SEAT KEY DIR")),
    };
    match done {
        Ok(true) => ExitCode::SUCCESS,
        // The limit came first.
        Ok(false) => ExitCode::from(3),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
