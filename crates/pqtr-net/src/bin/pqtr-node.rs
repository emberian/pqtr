//! A validator that runs consensus and nothing on it. See `pqtr_net::cli`.
#![forbid(unsafe_code)]
use pqtr_net::run::Load;
use std::process::ExitCode;

fn main() -> ExitCode {
    pqtr_net::cli::main(|c, _| {
        Load::read(&c.protocol).ok_or_else(|| "the protocol is not consensus alone".into())
    })
}
