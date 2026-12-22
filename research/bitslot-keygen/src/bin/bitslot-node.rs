//! A validator of a bit-slot key generation session, as `pqtr_net::cli`
//! runs it, and a check of a finished run:
//!
//! `bitslot-node check N REPORT.json...`
use std::process::ExitCode;

fn check(n: &str, reports: &[String]) -> Result<usize, String> {
    let read = |path: &String| -> Result<_, String> {
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        let r: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let seat = r["seat"].as_u64().ok_or("no seat")? as usize;
        Ok((seat, r["protocol"]["result"].clone()))
    };
    let mut all = reports.iter().map(read).collect::<Result<Vec<_>, _>>()?;
    all.sort_by_key(|x| x.0);
    bitslot_keygen::node::check(n.parse().map_err(|_| "N")?, &all)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [word, n, reports @ ..] = &args[..]
        && word == "check"
    {
        return match check(n, reports) {
            Ok(k) => {
                println!("{k} shares hold one key and it decapsulates");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    pqtr_net::cli::main(bitslot_keygen::node::program)
}
