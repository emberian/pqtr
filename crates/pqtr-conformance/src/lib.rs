//! Harness for the conformance tests: the Isabelle models, exported as SML and run by
//! Poly/ML, answer the same inputs as the Rust code, and the tests compare the answers
//! exactly. `docs/CONFORMANCE.md` lists what is bound this way and what is not.
//!
//! The runner is a subprocess with a line protocol (`runner/00_lib.sml`): a command and
//! whitespace-separated tokens in, `ok` and tokens out. `scripts/build-runner.sh` builds it
//! from the theories; a test that finds no runner prints why and passes, unless
//! `PQTR_CONFORMANCE_REQUIRE` is set, in which case it fails.
#![forbid(unsafe_code)]
use std::fmt::Display;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

pub struct Runner {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// Where the built runner is: `PQTR_CONFORMANCE_RUNNER`, or `generated/runner` in this crate.
pub fn runner_path() -> PathBuf {
    match std::env::var_os("PQTR_CONFORMANCE_RUNNER") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("generated/runner"),
    }
}

impl Runner {
    /// The runner, if it is built and has every command in `needs`. Otherwise the reason is
    /// printed and the caller returns (or, with `PQTR_CONFORMANCE_REQUIRE` set, this panics).
    pub fn start(needs: &[&str]) -> Option<Self> {
        let path = runner_path();
        let skip = |why: String| {
            let msg = format!(
                "SKIPPED: {why}. Build the runner with crates/pqtr-conformance/scripts/build-runner.sh"
            );
            assert!(
                std::env::var_os("PQTR_CONFORMANCE_REQUIRE").is_none(),
                "{msg}"
            );
            eprintln!("{msg}");
            None
        };
        if !path.exists() {
            return skip(format!("no conformance runner at {}", path.display()));
        }
        let mut child = Command::new(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {}: {e}", path.display()));
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut r = Self {
            child,
            stdin,
            stdout,
        };
        let have = r.call("commands");
        let have: Vec<&str> = have.split_whitespace().collect();
        if let Some(missing) = needs.iter().find(|c| !have.contains(c)) {
            return skip(format!(
                "the runner at {} has no command {missing}",
                path.display()
            ));
        }
        Some(r)
    }

    /// One request, one reply; the reply without its `ok`. An `err` reply panics.
    pub fn call(&mut self, request: &str) -> String {
        match self.try_call(request) {
            Ok(r) => r,
            Err(e) => {
                // a request can be thousands of tokens: show its start
                let shown: String = request.chars().take(400).collect();
                panic!(
                    "runner: {e}\nrequest ({} characters): {shown}",
                    request.len()
                )
            }
        }
    }

    pub fn try_call(&mut self, request: &str) -> Result<String, String> {
        assert!(!request.contains('\n'));
        writeln!(self.stdin, "{request}").expect("runner stdin");
        self.stdin.flush().expect("runner stdin");
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("runner stdout");
        assert!(
            n > 0,
            "the runner exited on a request of {} characters",
            request.len()
        );
        let line = line.trim_end();
        match line.strip_prefix("ok") {
            Some(rest) => Ok(rest.trim_start().to_string()),
            None => Err(line.to_string()),
        }
    }

    /// The reply as integers.
    pub fn ints(&mut self, request: &str) -> Vec<i128> {
        parse_ints(&self.call(request))
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn parse_ints(reply: &str) -> Vec<i128> {
    reply
        .split_whitespace()
        .map(|t| {
            t.parse()
                .unwrap_or_else(|_| panic!("not an integer: {t} in {reply}"))
        })
        .collect()
}

/// Request tokens: a list is its length, then its elements.
#[derive(Default)]
pub struct Req(String);

impl Req {
    pub fn new(cmd: &str) -> Self {
        Self(cmd.to_string())
    }
    pub fn tok(mut self, t: impl Display) -> Self {
        self.0.push(' ');
        self.0.push_str(&t.to_string());
        self
    }
    pub fn flag(self, b: bool) -> Self {
        self.tok(b as u8)
    }
    pub fn list<T: Display>(mut self, xs: impl IntoIterator<Item = T>) -> Self {
        let items: Vec<String> = xs.into_iter().map(|x| x.to_string()).collect();
        self = self.tok(items.len());
        items.into_iter().fold(self, Req::tok)
    }
    pub fn lists<T: Display, I: IntoIterator<Item = T>>(
        mut self,
        xss: impl IntoIterator<Item = I>,
    ) -> Self {
        let rows: Vec<Vec<String>> = xss
            .into_iter()
            .map(|r| r.into_iter().map(|x| x.to_string()).collect())
            .collect();
        self = self.tok(rows.len());
        rows.into_iter().fold(self, Req::list)
    }
    /// `0`, or `1` and the value.
    pub fn opt<T: Display>(self, x: Option<T>) -> Self {
        match x {
            None => self.tok(0),
            Some(x) => self.tok(1).tok(x),
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Reads reply tokens in the runner's encoding.
pub struct Reply<'a>(std::str::SplitWhitespace<'a>);

impl<'a> Reply<'a> {
    pub fn new(s: &'a str) -> Self {
        Self(s.split_whitespace())
    }
    pub fn int(&mut self) -> i128 {
        let t = self.0.next().expect("reply ended early");
        t.parse().unwrap_or_else(|_| panic!("not an integer: {t}"))
    }
    pub fn flag(&mut self) -> bool {
        match self.int() {
            0 => false,
            1 => true,
            x => panic!("not a boolean: {x}"),
        }
    }
    pub fn list<T>(&mut self, mut item: impl FnMut(&mut Self) -> T) -> Vec<T> {
        let n = self.int();
        (0..n).map(|_| item(self)).collect()
    }
    pub fn ints(&mut self) -> Vec<i128> {
        self.list(Self::int)
    }
    pub fn opt<T>(&mut self, item: impl FnOnce(&mut Self) -> T) -> Option<T> {
        self.flag().then(|| item(self))
    }
    pub fn end(mut self) {
        assert!(self.0.next().is_none(), "reply has more tokens");
    }
}

/// Deterministic inputs from a seed (SplitMix64). A failing case is reproduced from the seed
/// its assertion prints.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// Uniform in `0..n` (n > 0); the modulo bias is irrelevant for test inputs.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo)
    }
    pub fn coin(&mut self) -> bool {
        self.next() & 1 == 1
    }
    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
    pub fn shuffle<T>(&mut self, xs: &mut [T]) {
        for i in (1..xs.len()).rev() {
            xs.swap(i, self.below(i as u64 + 1) as usize);
        }
    }
    /// `k` distinct values of `0..n`, in random order.
    pub fn subset(&mut self, n: usize, k: usize) -> Vec<usize> {
        let mut all: Vec<usize> = (0..n).collect();
        self.shuffle(&mut all);
        all.truncate(k);
        all
    }
}
