//! The shuffle as pqtr-sched's `Mint`: one committee and one batch of
//! admission keys. The properties of the trait's contract:
//! - *hiding*: a hidden value is x + r with r uniform and shared among the
//!   validators: nothing for t of them;
//! - *unlinkability*: at most 2^-lambda from uniform, for the schedule's
//!   proved lambda, against t validators and any buyers;
//! - *completeness*: whatever t validators do, every hidden value that is
//!   posted is in the output;
//! - *one use*: the batch opens once, and a slot takes only what its buyer
//!   signed, so a copied or altered value opens nothing.
use crate::{field::Gf, online::*, schedule::Kind};
use pqtr_core::{Hash, sha3_256};
use pqtr_sched::{Error, Mint};

/// 32 bytes as field elements; the bits past the 256th are zero.
pub fn to_item<F: Gf>(h: &Hash) -> Vec<F::E> {
    let len = 256usize.div_ceil(F::W);
    let mut b = h.to_vec();
    b.resize(F::packed_len(len), 0);
    F::unpack(&b, len).expect("canonical: the padding is zero")
}
/// None for an item that is not 32 bytes: some buyer's own doing.
pub fn from_item<F: Gf>(x: &[F::E]) -> Option<Hash> {
    let b = F::pack(x);
    let (h, rest) = b.split_first_chunk::<32>()?;
    rest.iter().all(|&b| b == 0).then_some(*h)
}

pub struct ShuffleMint<F: Gf> {
    committee: Option<Committee<F>>,
    next: u32,
    /// After the batch: what it cost and whom it convicts.
    pub report: Option<Report>,
}

impl<F: Gf> ShuffleMint<F> {
    /// None unless items are 32 bytes and the schedule has the proved
    /// shape. Its layer count is the caller's: see `Schedule::proved`.
    pub fn new(committee: Committee<F>) -> Option<Self> {
        let ok = committee.cfg.item_bits == 256 && committee.cfg.schedule.kind == Kind::PassThenPartitions;
        ok.then_some(Self {
            committee: Some(committee),
            next: 0,
            report: None,
        })
    }
}

impl<F: Gf> Mint for ShuffleMint<F> {
    /// Slot by slot, so a batch holds as many keys as the network has
    /// positions. The commitment is in the derivation so that coins used
    /// twice by mistake do not give two buyers one signing key.
    fn hide(&mut self, commitment: &Hash, coins: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let c = self.committee.as_mut().ok_or(Error::InvalidAccess)?;
        let seed = sha3_256(&[b"pqtr/shuffle/v1/buyer", coins, commitment]);
        let (sender, request) = Sender::new(self.next, &seed, &c.session, c.pki());
        let got = c.masks(&[(&sender, &request)], &HONEST).map_err(|_| Error::InvalidAccess)?;
        self.next += 1;
        let input = sender.input::<F>(&c.cfg, &c.session, &to_item::<F>(commitment), &got[0]);
        Ok(input.ok_or(Error::InvalidAccess)?.encode())
    }

    fn open(&mut self, hidden: &[&[u8]]) -> Result<Vec<Hash>, Error> {
        let Some(c) = self.committee.take() else {
            return Ok(vec![]);
        };
        let inputs: Vec<Input> = hidden.iter().filter_map(|h| Input::decode(h)).collect();
        match c.close(&inputs).mix(Beacon::Opened, &HONEST) {
            Ok(out) => {
                // The empty slots came out as that many zeros.
                let mut empty = out.empty.len();
                let list = out.items.iter().filter_map(|x| from_item::<F>(x)).filter(|h| {
                    let skip = *h == [0; 32] && empty > 0;
                    empty -= skip as usize;
                    !skip
                });
                let list = list.collect();
                self.report = Some(out.report);
                Ok(list)
            }
            Err(report) => {
                self.report = Some(report);
                Err(Error::InvalidAccess)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{field::*, prep, schedule::Schedule};
    use pqtr_sched::{KeyList, Purchase};

    fn mint<F: Gf>(kind: Schedule) -> Option<ShuffleMint<F>> {
        let cfg = Config { n: 4, t: 1, item_bits: 256, schedule: kind, auth: Auth::Mac, opening: Opening::Full, parts: 1 };
        ShuffleMint::new(Committee::new(cfg, b"epoch 7", &[1; 32], &prep::Adversary::default()).unwrap())
    }

    fn lists_every_key<F: Gf>() {
        let mut m = mint::<F>(Schedule::custom(8, 2, 6)).unwrap();
        // One key is all zeros: only as many zeros as slots are empty go.
        let keys: Vec<Hash> = (0..5u8).map(|i| [i * 60; 32]).collect();
        let hidden: Vec<Vec<u8>> = keys.iter().map(|k| m.hide(k, &[3; 32]).unwrap()).collect();
        // A copy, an altered copy and noise open nothing.
        let mut bent = hidden[0].clone();
        *bent.last_mut().unwrap() ^= 1;
        let buy = |account: u8, hidden: Vec<Vec<u8>>| Purchase { account: [account; 32], class: 1, epoch: 7, hidden };
        let purchases = [
            buy(9, vec![bent, vec![1, 2, 3], vec![]]),
            buy(1, hidden[..2].to_vec()),
            buy(2, hidden[2..].to_vec()),
            buy(3, vec![hidden[0].clone()]),
        ];
        let list = KeyList::mint(1, 7, &purchases, &mut m).unwrap();
        assert_eq!(list.keys(), keys);
        assert!(m.report.as_ref().unwrap().evidence.is_empty());
        // The batch opens once.
        assert_eq!(m.open(&[&hidden[1]]).unwrap(), Vec::<Hash>::new());
        assert!(m.hide(&keys[0], &[4; 32]).is_err());
    }

    #[test]
    fn mint_lists_every_key_once() {
        lists_every_key::<G8>();
        lists_every_key::<G10>();
    }

    #[test]
    fn mint_is_full_at_m_keys_and_wants_the_proved_shape() {
        assert!(mint::<G8>(Schedule::unproved_passes_only(2, 2, 3)).is_none());
        let mut m = mint::<G8>(Schedule::custom(2, 2, 3)).unwrap();
        m.hide(&[1; 32], &[0; 32]).unwrap();
        m.hide(&[2; 32], &[0; 32]).unwrap();
        assert!(m.hide(&[3; 32], &[0; 32]).is_err());
    }

    #[test]
    fn items_are_32_bytes_in_either_field() {
        let h: Hash = std::array::from_fn(|i| 255 - i as u8);
        assert_eq!((to_item::<G8>(&h).len(), to_item::<G10>(&h).len()), (32, 26));
        assert_eq!(from_item::<G8>(&to_item::<G8>(&h)), Some(h));
        let mut x = to_item::<G10>(&h);
        assert_eq!(from_item::<G10>(&x), Some(h));
        // Four bits are left over in the 26th element.
        x[25] |= 1 << 9;
        assert_eq!(from_item::<G10>(&x), None);
    }
}
