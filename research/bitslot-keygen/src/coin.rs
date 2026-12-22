//! Model of a finalized chain. The provider supplies the first height at
//! which its value was available. The protocol cannot attest that fact.
use pqtr_core::{Hash, keccak};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Stage {
    Bits,
    Quotient,
    Answers,
    Qualified,
    CommittedT,
    Claims,
}

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub stage: Stage,
    pub checkpoint: Hash,
    pub finalized: u64,
}

pub struct Coin {
    pub known_at: u64,
    pub value: Hash,
}

/// Test/measurement chain. Called only on finalization of a whole round.
pub fn local_chain(req: Request) -> Coin {
    Coin {
        known_at: req.finalized + 1,
        value: super::wire::fresh(),
    }
}

pub(crate) struct Chain<C> {
    pub height: u64,
    pub head: Hash,
    pub provider: C,
    pub seen: Vec<Hash>,
}

impl<C: FnMut(Request) -> Coin> Chain<C> {
    pub fn draw(
        &mut self,
        stage: Stage,
        records: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> Result<Hash, Stage> {
        let mut checkpoint = keccak(&[b"bitslot/checkpoint", &self.head, &[stage as u8]]);
        for record in records {
            checkpoint = keccak(&[&checkpoint, record.as_ref()]);
        }
        let finalized = self.height + 1;
        let coin = (self.provider)(Request {
            stage,
            checkpoint,
            finalized,
        });
        if coin.known_at <= finalized || self.seen.contains(&coin.value) {
            return Err(stage);
        }
        self.seen.push(coin.value);
        self.height = coin.known_at;
        self.head = keccak(&[b"bitslot/coin", &checkpoint, &coin.value]);
        Ok(self.head)
    }
}
