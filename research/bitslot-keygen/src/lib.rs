//! Bit-slot key generation prototype.
//!
//! **This crate describes the earlier `z`.** The decapsulation key it assembles
//! (`key.rs`) takes ML-KEM's implicit-rejection value as
//! `z = SHAKE256("pqtr/mpc/v2/z", ek, s-hat)`, which is how `pqtr-mpc` derived it
//! before it took `z` from shared randomness (`pqtr_mpc::release::z_from_shared`,
//! 34 shared elements of GF(3329) per key). This prototype shares no such
//! randomness; generating it would add 34 shared values per key to the dealing
//! and to every size in `REPORT.md`, and has not been done.
#![forbid(unsafe_code)]

mod coin;
mod dealing;
mod proof;
mod wire;
pub use coin::{Coin, Request, Stage, local_chain};
pub use pqtr_bft::sim::Traffic;
use pqtr_core::sig;
use proof::Params;
use std::cell::RefCell;
use std::collections::BTreeMap;
pub use wire::Shared;
use wire::{Board, Kind, Net, fresh};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    EarlyCoin(Stage),
    TooFew,
    BadProjection(usize),
    Inconsistent,
    /// This validator asked for a missing row and its request is not on
    /// record: it holds no share, and the others go on without it.
    Unheard,
}
impl From<Stage> for Error {
    fn from(stage: Stage) -> Self {
        Self::EarlyCoin(stage)
    }
}

// The simulation can deviate before signing or corrupt a signed packet in
// transit. No resolver takes this list.
#[derive(PartialEq, Eq)]
#[allow(dead_code)]
enum Fault {
    NonBit(usize),
    OffRow(usize, usize),
    Constant(usize),
    Lost(usize, usize, Kind),
    BadRepair(usize, usize),
    ForgeComplaint(usize, usize),
    FalseComplaint(usize, usize),
    BadTag(usize),
    BadClaim(usize),
    BadConfirm(usize),
    FalseTagComplaint(usize, usize),
    ForgeTagComplaint(usize, usize),
    CommittedWrong(usize),
    Wrong(usize),
    Forged(usize),
    Unsigned(usize, Kind),
}

#[cfg(test)]
fn setup(n: usize) -> Board {
    Board::new(Net::new(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Fault::*;

    #[test]
    fn bitslot_dealings() {
        let p = Params::new(16);
        let mut board = setup(p.n);
        let net = board.net();
        let mut chain = coin::Chain {
            height: 0,
            head: board.session,
            provider: local_chain,
            seen: vec![],
        };
        let faults = [
            NonBit(0),
            OffRow(1, 15),
            Constant(2),
            Lost(3, 4, Kind::Bits),
            BadRepair(3, 4),
            Lost(5, 6, Kind::Quotient),
            ForgeComplaint(7, 8),
            FalseComplaint(9, 10),
        ];
        let mut round = dealing::Round {
            p,
            board: &mut board,
            faults: &faults,
            complaints: 0,
            repairs: 0,
        };
        let (ok, _) = wire::block(&net, round.qualify(&mut chain)).unwrap();
        assert_eq!(
            ok.iter().map(|d| d.id).collect::<Vec<_>>(),
            (4..16).collect::<Vec<_>>()
        );
        assert_eq!((round.complaints, round.repairs), (3, 2));
    }

    #[test]
    fn bitslot_refuses_early_coin() {
        let mut chain = coin::Chain {
            height: 7,
            head: [0; 32],
            provider: |req: Request| Coin {
                known_at: req.finalized,
                value: [1; 32],
            },
            seen: vec![],
        };
        assert_eq!(chain.draw(Stage::Bits, [b"root"]), Err(Stage::Bits));
    }
}

mod key;
pub mod node;
mod opening;
mod seeded;
mod stripes;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bytes {
    pub posted: usize,
    pub private: usize,
}

pub struct Output {
    pub ek: [u8; 1184],
    pub rejected: Vec<usize>,
    pub blamed: Vec<usize>,
    /// Total for the whole session. Divide once by the number of outputs.
    pub bytes: Bytes,
    n: usize,
    /// Of the validators this program plays.
    shares: BTreeMap<usize, Vec<pqtr_mpc::field::F>>,
}

impl Output {
    pub fn shares(&self) -> &BTreeMap<usize, Vec<pqtr_mpc::field::F>> {
        &self.shares
    }

    /// Honest release from the ŝ shares that distinct participants have
    /// published. The simulation holds them all.
    pub fn release(&self, ids: &[usize]) -> Result<[u8; 2400], Error> {
        let p = Params::new(self.n);
        let mut seen = vec![false; p.n];
        let mut points = vec![];
        for &v in ids {
            let share = self.shares.get(&v).filter(|s| s.len() == 768);
            let (Some(share), Some(false)) = (share, seen.get(v)) else {
                return Err(Error::Inconsistent);
            };
            seen[v] = true;
            points.push((v, share.clone()));
        }
        key::release(&self.ek, &key::reconstruct(p.k(), &points)?)
    }

    /// Sender input consists solely of the authenticated encapsulation key.
    pub fn encapsulate(ek: [u8; 1184]) -> Option<([u8; 1088], [u8; 32])> {
        use libcrux_ml_kem::mlkem768 as kem;
        let pk = kem::MlKem768PublicKey::from(ek);
        if !kem::validate_public_key(&pk) {
            return None;
        }
        let (ct, ss) = kem::encapsulate(&pk, fresh());
        Some((ct.as_ref().try_into().unwrap(), ss))
    }
}

/// Run one complete session with a finality-aware external coin provider.
pub fn generate(n: usize, provider: impl FnMut(Request) -> Coin) -> Result<Output, Error> {
    Ok(generate_batch(n, 1, provider)?.pop().unwrap())
}

/// Generate 1..=96 keys in one dealing and opening session (11..=3328 parties).
pub fn generate_batch(
    n: usize,
    keys: usize,
    provider: impl FnMut(Request) -> Coin,
) -> Result<Vec<Output>, Error> {
    generate_sessions(n, keys, 1, provider)
        .sessions
        .pop()
        .unwrap()
}

/// The sessions of one run, and what they share.
pub struct Run {
    pub sessions: Vec<Result<Vec<Output>, Error>>,
    pub shared: Shared,
    /// What one validator received from consensus: blocks with the record,
    /// votes, RATIFYs. The roots are in it.
    pub consensus: Traffic,
}

/// Run several sessions of `keys` keys each side by side on one chain. A
/// validator signs one statement per round for all of them.
pub fn generate_sessions(
    n: usize,
    keys: usize,
    sessions: usize,
    provider: impl FnMut(Request) -> Coin,
) -> Run {
    run(n, keys, provider, &vec![&[][..]; sessions])
}

fn run(n: usize, keys: usize, provider: impl FnMut(Request) -> Coin, faults: &[&[Fault]]) -> Run {
    run_on(&Net::new(n), keys, provider, faults)
}

fn run_on(
    net: &std::rc::Rc<Net>,
    keys: usize,
    provider: impl FnMut(Request) -> Coin,
    faults: &[&[Fault]],
) -> Run {
    let provider = RefCell::new(provider);
    let draw = |req| (provider.borrow_mut())(req);
    let tasks = faults
        .iter()
        .map(|faults| Box::pin(session(Board::new(net.clone()), keys, draw, faults)) as _)
        .collect();
    Run {
        sessions: wire::drive(net, tasks),
        shared: net.shared(),
        consensus: net.traffic(),
    }
}

#[cfg(test)]
fn faulty(n: usize, keys: usize, faults: &[Fault]) -> Result<Vec<Output>, Error> {
    run(n, keys, local_chain, &[faults]).sessions.pop().unwrap()
}

async fn session(
    mut board: Board,
    keys: usize,
    provider: impl FnMut(Request) -> Coin,
    faults: &[Fault],
) -> Result<Vec<Output>, Error> {
    let p = Params::batch(board.private.len(), keys);
    let unsigned = |fault: &Fault| match fault {
        Fault::Unsigned(v, kind) => Some((*v, *kind)),
        _ => None,
    };
    board.unsigned = faults.iter().filter_map(unsigned).collect();
    let mut chain = coin::Chain {
        height: 0,
        head: board.session,
        provider,
        seen: vec![],
    };
    let mut round = dealing::Round {
        p,
        board: &mut board,
        faults,
        repairs: 0,
        complaints: 0,
    };
    let (dealers, seed) = round.qualify(&mut chain).await?;
    round.open(&mut chain, &dealers, seed).await
}

#[cfg(test)]
mod integration;

/// One session's own bytes per receiver, including local slots: the bodies
/// of every message. The chain provides addressing, finality and randomness.
/// What authenticates the messages is in [shared_bytes].
pub fn honest_bytes(n: usize) -> Bytes {
    batch_bytes(n, 1)
}
pub fn batch_bytes(n: usize, keys: usize) -> Bytes {
    use pqtr_mpc::ext::EXT_BYTES;
    let p = Params::batch(n, keys);
    let header = 32 + EXT_BYTES;
    let dealt = (0..n)
        .map(|d| wire::size(p, Kind::Bits, d, 0) + wire::size(p, Kind::Quotient, d, 0))
        .sum::<usize>();
    // Answers, two polynomials and a commitment per validator.
    let posted = n * ((p.l + 1 + 2 * p.k()) * EXT_BYTES + 32);
    if stripes::use_stripes(p) {
        // A slice of every opening in private; the claims add up to one
        // opening without its header; a confirmation per validator.
        let slice = stripes::split(p, &vec![0; header + 1152 * keys])[0].1.len();
        return Bytes {
            private: dealt + n * slice,
            posted: posted + 1152 * keys + n * EXT_BYTES,
        };
    }
    Bytes {
        private: dealt,
        posted: posted + n * (header + 1152 * keys),
    }
}

/// What an honest run of any number of such sessions shares: seven rounds
/// with a statement of every validator, nine with stripes, and for every
/// private round one salt and one path from each sender.
pub fn shared_bytes(n: usize, keys: usize) -> Shared {
    let striped = stripes::use_stripes(Params::batch(n, keys));
    let (statements, private) = if striped { (9, 3) } else { (7, 2) };
    let path = 1 + pqtr_core::auth::branch_len(n as u32, 0);
    Shared {
        rounds: if striped { 15 } else { 13 },
        statements: n * statements,
        posted: 32 * n * statements,
        private: 32 * n * private * path,
    }
}

impl Shared {
    /// Bytes of signatures when each statement carries one of its own.
    pub fn signatures(&self) -> usize {
        self.statements * sig::SIG_LEN
    }
}
