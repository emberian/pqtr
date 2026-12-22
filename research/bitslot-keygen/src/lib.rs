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

// Deviations are injected before signing. No resolver takes this list.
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
    CommittedWrong(usize),
    Wrong(usize),
    Forged(usize),
}

fn setup(n: usize) -> (Board, Vec<sig::SigningKey>) {
    let (keys, secret) = (0..n).map(|_| sig::keygen(&fresh())).unzip();
    (
        Board {
            session: fresh(),
            keys,
            public: 0,
            private: vec![0; n],
        },
        secret,
    )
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
