//! Bit-slot key generation prototype.
#![forbid(unsafe_code)]

mod coin;
mod dealing;
mod proof;
mod wire;
pub use coin::{Coin, Request, Stage, local_chain};
use pqtr_core::sig;
use proof::Params;
use wire::{Board, Kind, fresh};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    EarlyCoin(Stage),
    TooFew,
    BadProjection(usize),
    Inconsistent,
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
}

fn setup(n: usize) -> (Board, Vec<sig::SigningKey>) {
    let (keys, secret) = (0..n).map(|_| sig::keygen(&fresh())).unzip();
    (Board::new(keys), secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Fault::*;

    #[test]
    fn bitslot_dealings() {
        let p = Params::new(16);
        let (mut board, keys) = setup(p.n);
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
            keys: &keys,
            faults: &faults,
            complaints: 0,
            repairs: 0,
        };
        let (ok, _) = round.qualify(&mut chain).unwrap();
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
    shares: Vec<Vec<pqtr_mpc::field::F>>,
}

impl Output {
    pub fn shares(&self) -> &[Vec<pqtr_mpc::field::F>] {
        &self.shares
    }

    /// The simulation holds all validators. Select distinct participants
    /// for honest release after publication of their stored ŝ shares.
    pub fn release(&self, ids: &[usize]) -> Result<[u8; 2400], Error> {
        let p = Params::new(self.shares.len());
        let mut seen = vec![false; p.n];
        let mut points = vec![];
        for &v in ids {
            if v >= p.n || seen[v] || self.shares[v].len() != 768 {
                return Err(Error::Inconsistent);
            }
            seen[v] = true;
            points.push((v, self.shares[v].clone()));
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
    run(n, provider, &[])
}

fn run(n: usize, provider: impl FnMut(Request) -> Coin, faults: &[Fault]) -> Result<Output, Error> {
    Ok(session(n, 1, provider, faults)?.pop().unwrap())
}

/// Generate 1..=96 keys in one dealing and opening session (11..=3328 parties).
pub fn generate_batch(
    n: usize,
    keys: usize,
    provider: impl FnMut(Request) -> Coin,
) -> Result<Vec<Output>, Error> {
    session(n, keys, provider, &[])
}

fn session(
    n: usize,
    keys: usize,
    provider: impl FnMut(Request) -> Coin,
    faults: &[Fault],
) -> Result<Vec<Output>, Error> {
    let p = Params::batch(n, keys);
    let (mut board, keys) = setup(n);
    let mut chain = coin::Chain {
        height: 0,
        head: board.session,
        provider,
        seen: vec![],
    };
    let mut round = dealing::Round {
        p,
        board: &mut board,
        keys: &keys,
        faults,
        repairs: 0,
        complaints: 0,
    };
    let (dealers, seed) = round.qualify(&mut chain)?;
    round.open(&mut chain, &dealers, seed)
}

#[cfg(test)]
mod integration;

/// Per receiver, including local slots. The chain provides addressing,
/// finality and randomness. Every signed payload and private path is counted.
pub fn honest_bytes(n: usize) -> Bytes {
    batch_bytes(n, 1)
}
pub fn batch_bytes(n: usize, keys: usize) -> Bytes {
    use pqtr_mpc::ext::EXT_BYTES;
    let p = Params::batch(n, keys);
    let private = (0..n)
        .map(|d| wire::size(p, Kind::Bits, d, 0) + wire::size(p, Kind::Quotient, d, 0))
        .sum::<usize>();
    let posted = n
        * (7 * sig::SIG_LEN
            + 2 * 32
            + (p.l + 1 + 2 * p.k()) * EXT_BYTES
            + 32
            + 32
            + EXT_BYTES
            + 1152 * keys);
    if stripes::use_stripes(p) {
        let (incoming, public) = stripes::extra(p);
        return Bytes {
            private: private + incoming,
            posted: posted - n * (32 + EXT_BYTES + 1152 * keys) + public,
        };
    }
    Bytes { private, posted }
}
