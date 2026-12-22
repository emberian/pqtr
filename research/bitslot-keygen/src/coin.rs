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
        // `height` is the last coin's `known_at`, the provider's word: at its largest value no
        // later height exists, and no coin can be drawn.
        let finalized = self.height.checked_add(1).ok_or(stage)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A provider that dates its coin at the last height there is leaves no height for the next
    /// one. The next draw is refused; before, it overflowed.
    #[test]
    fn bitslot_coin_at_the_last_height_ends_the_chain() {
        let mut next = 0u8;
        let mut chain = Chain {
            height: 0,
            head: [0; 32],
            provider: |_: Request| {
                next += 1;
                Coin {
                    known_at: u64::MAX,
                    value: [next; 32],
                }
            },
            seen: vec![],
        };
        assert!(chain.draw(Stage::Bits, [b"root"]).is_ok());
        assert_eq!(chain.height, u64::MAX);
        assert_eq!(chain.draw(Stage::Quotient, [b"root"]), Err(Stage::Quotient));
        assert_eq!(chain.seen.len(), 1);
    }
}
