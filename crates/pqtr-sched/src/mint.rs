//! Unlinkable admission: keys bought in public, listed by a mint that hides
//! who bought which, and spent to fund a reservation. Cells of one size.
//!
//! What a ticketed cell shows without this module: the reservation names a
//! holder, the holder paid from somewhere, and the cell has the length of
//! its payload. With it:
//!
//! - **Buying is public, the key is not.** An account posts a [Purchase]:
//!   a payment and, per key, the key's 32-byte commitment hidden by the
//!   mint's [Mint::hide]. Nobody but the mint can open a hidden value.
//! - **One list per class and epoch.** [KeyList::mint] opens every hidden
//!   value bought in the epoch and lists the commitments in ascending
//!   order. The order is a function of the set, so it says nothing; what
//!   links a listed key to its purchase is only what the mint knows.
//! - **A listed key signs once.** A [Spend] pays for one ticket of a tag
//!   and names the holder that will sign the cell: a second one-time key.
//!   The list is the chain's [Funding]: a reservation is charged against a
//!   posted spend, and a key is spent when the charge succeeds, not before.
//!   Neither the spend nor the reservation nor the cell names an account.
//! - **Uniform cells.** A [Class] fixes the padded payload length, so every
//!   cell of a class under one policy has the same length.
//!
//! Two mints are here. [PadMint] is a STUB: one trusted party that holds a
//! one-time pad per key and therefore knows every link. It stands where a
//! threshold mint holds the pads in shared form and opens the list in a
//! joint computation. [Cascade] is a chain of mixers with one ML-KEM layer
//! each. If one mixer follows the protocol and erases its key, no other
//! party links a listed key to its purchase; a mixer that drops or replaces
//! items is noticed by the buyers whose keys are missing, and the list must
//! then be discarded and bought again with fresh keys. Neither mint is
//! robust: any mixer can stop a cascade.
//!
//! Not here: how a spend, a reservation and a cell travel. If they reach
//! the chain from the buyer's network address, that address is the link.
//! Private fetch of a ticket's keys is not here either.
use crate::envelope::{Access, Disclosure};
use crate::ots::{OneTimeKey, OneTimeSignature};
use crate::reservation::{Funding, Reservation};
use crate::schedule::PublicKey;
use crate::tag::Tag;
use crate::{Error, random};
use libcrux_ml_kem::mlkem768 as kem;
use pqtr_core::{Hash, body, sha3_256, shake256, take};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const SPEND: &[u8] = b"pqtr/v2/admission-spend";
const LAYER: &[u8] = b"pqtr/v2/mint-layer";
const KEM: usize = 1088;

/// A size class of cells. The payload is framed as length:u32 || payload
/// and filled with zeros to `payload` bytes, so the sealed length does not
/// depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Class {
    pub id: u16,
    /// The longest payload of the class, in bytes.
    pub payload: u32,
}

impl Class {
    fn padded(&self) -> usize {
        4 + self.payload as usize
    }

    pub fn pad(&self, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if payload.len() > self.payload as usize {
            return Err(Error::InvalidAccess);
        }
        let mut out = Zeroizing::new(vec![0u8; self.padded()]);
        out[..4].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[4..4 + payload.len()].copy_from_slice(payload);
        Ok(out)
    }

    /// Refuses a frame of another length and a fill that is not zero.
    pub fn unpad(&self, padded: &[u8]) -> Result<Vec<u8>, Error> {
        let (len, rest) = padded
            .split_first_chunk::<4>()
            .filter(|_| padded.len() == self.padded())
            .ok_or(Error::InvalidEncoding)?;
        let len = u32::from_le_bytes(*len) as usize;
        if len > rest.len() || rest[len..].iter().any(|&b| b != 0) {
            return Err(Error::InvalidEncoding);
        }
        Ok(rest[..len].to_vec())
    }

    /// The length of every public ciphertext of the class under a policy.
    pub fn sealed_len(&self, access: &Access) -> usize {
        access.sealed_len(self.padded())
    }

    /// The admission check of a class: a ciphertext of any other length is
    /// not a cell of it.
    pub fn check(&self, access: &Access, ciphertext: &[u8]) -> Result<(), Error> {
        if ciphertext.len() != self.sealed_len(access) {
            return Err(Error::InvalidEncoding);
        }
        Ok(())
    }

    pub fn seal(&self, access: &Access, ctx: &[u8], payload: &[u8]) -> Result<Vec<u8>, Error> {
        access.encrypt(ctx, &self.pad(payload)?)
    }

    pub fn open<D: Disclosure>(
        &self,
        access: &Access,
        ctx: &[u8],
        ciphertext: &[u8],
        releases: &[D],
    ) -> Result<Vec<u8>, Error> {
        self.check(access, ciphertext)?;
        let padded = Zeroizing::new(access.decrypt(ctx, ciphertext, releases)?);
        self.unpad(&padded)
    }
}

/// A public purchase of keys of one class for one epoch. `hidden` holds one
/// value per key, from [Mint::hide]. The payment is the chain's business.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purchase {
    pub account: Hash,
    pub class: u16,
    pub epoch: u64,
    pub hidden: Vec<Vec<u8>>,
}

/// Opens the hidden commitments of an epoch's purchases without showing
/// which purchase a commitment came from.
///
/// A mint that is to stand in a deployment gives these properties, and an
/// implementation states which of them it has:
/// - *hiding*: a hidden value says nothing about its commitment to anyone
///   who may not open it;
/// - *unlinkability*: after `open`, a coalition below the mint's stated
///   bound cannot tell which hidden value a listed commitment came from,
///   beyond what the list itself gives away;
/// - *completeness*: every honestly hidden commitment is in the output, or
///   its buyer can tell that it is not;
/// - *one use*: a hidden value opens in one `open` only, so a value copied
///   into a later epoch opens nothing.
///
/// The output order is not part of the contract: [KeyList::mint] sorts.
pub trait Mint {
    /// The buyer's step: hide one commitment with 32 uniform bytes.
    fn hide(&mut self, commitment: &Hash, coins: &[u8; 32]) -> Result<Vec<u8>, Error>;
    /// The mint's step: every hidden value that opens, in any order. A
    /// value that does not open is left out.
    fn open(&mut self, hidden: &[&[u8]]) -> Result<Vec<Hash>, Error>;
}

/// STUB mint: one trusted party with a one-time pad per key. It knows which
/// purchase every listed key came from. Towards everyone else a hidden
/// value is uniform and independent of its commitment. Use it to test what
/// the rest of the chain shows, never to hide a buyer from the mint.
#[derive(Default)]
pub struct PadMint {
    /// Hidden value to pad, until opened.
    pads: BTreeMap<Hash, Hash>,
}

impl Mint for PadMint {
    fn hide(&mut self, commitment: &Hash, coins: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let hidden: Hash = std::array::from_fn(|i| commitment[i] ^ coins[i]);
        self.pads.insert(hidden, *coins);
        Ok(hidden.to_vec())
    }

    fn open(&mut self, hidden: &[&[u8]]) -> Result<Vec<Hash>, Error> {
        let mut out = Vec::with_capacity(hidden.len());
        for h in hidden {
            let Ok(h) = Hash::try_from(*h) else { continue };
            if let Some(pad) = self.pads.remove(&h) {
                out.push(std::array::from_fn(|i| h[i] ^ pad[i]));
            }
        }
        Ok(out)
    }
}

/// One mixer of a [Cascade]: an ML-KEM key used for one batch.
pub struct Mixer {
    public: PublicKey,
    pair: Option<kem::MlKem768KeyPair>,
}

impl Mixer {
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 64]);
        seed[..32].copy_from_slice(&*random()?);
        seed[32..].copy_from_slice(&*random()?);
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &[u8; 64]) -> Self {
        let pair = kem::generate_key_pair(*seed);
        Self {
            public: *pair.pk(),
            pair: Some(pair),
        }
    }

    pub fn key(&self) -> PublicKey {
        self.public
    }

    /// Remove this mixer's layer from every item, drop what does not open
    /// and what is repeated, and sort. The key is erased: a second batch
    /// opens nothing, so a value replayed later is not linked to this one.
    pub fn peel(&mut self, batch: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let Some(pair) = self.pair.take() else {
            return Vec::new();
        };
        let mut out: Vec<Vec<u8>> = batch
            .iter()
            .filter_map(|item| {
                let (ct, sealed) = item.split_first_chunk::<KEM>()?;
                let ss = Zeroizing::new(kem::decapsulate(pair.private_key(), &(*ct).into()));
                body::open(&layer_key(&ss, ct), LAYER, sealed).ok()
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

fn layer_key(ss: &[u8; 32], ct: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    shake256(&[LAYER, ss, ct], &mut *k);
    k
}

/// A chain of mixers. A buyer wraps its commitment in one layer per mixer,
/// the last mixer's innermost; each mixer in turn peels its layer and sorts.
/// Privacy needs one mixer that follows the protocol and erases its key.
/// It is not robust, and it does not prove that a mixer kept every item:
/// see the module text.
pub struct Cascade {
    pub mixers: Vec<Mixer>,
}

impl Cascade {
    /// Bytes of a hidden value: 32 plus one layer per mixer.
    pub fn hidden_len(&self) -> usize {
        32 + self.mixers.len() * (KEM + body::OVERHEAD)
    }
}

impl Mint for Cascade {
    fn hide(&mut self, commitment: &Hash, coins: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let mut item = commitment.to_vec();
        for (i, mixer) in self.mixers.iter().enumerate().rev() {
            let key = kem::MlKem768PublicKey::from(mixer.public);
            if !kem::validate_public_key(&key) {
                return Err(Error::InvalidKey);
            }
            let mut layer = Zeroizing::new([0u8; 32]);
            // The commitment is in the derivation so that coins used twice
            // by mistake do not give two items one layer key.
            shake256(
                &[LAYER, coins, commitment, &(i as u32).to_le_bytes()],
                &mut *layer,
            );
            let (ct, ss) = kem::encapsulate(&key, *layer);
            let ss = Zeroizing::new(ss);
            let sealed = body::seal(&layer_key(&ss, ct.as_ref()), LAYER, &item)
                .map_err(|_| Error::BodyAuthentication)?;
            item = ct.as_ref().to_vec();
            item.extend(sealed);
        }
        Ok(item)
    }

    fn open(&mut self, hidden: &[&[u8]]) -> Result<Vec<Hash>, Error> {
        let mut batch: Vec<Vec<u8>> = hidden.iter().map(|h| h.to_vec()).collect();
        for mixer in &mut self.mixers {
            batch = mixer.peel(&batch);
        }
        Ok(batch
            .iter()
            .filter_map(|c| Hash::try_from(c.as_slice()).ok())
            .collect())
    }
}

/// A listed key pays for one ticket of a tag and names the holder that will
/// sign the cell. The listed key signs this once and nothing else. The
/// listed key itself does not travel: the signature gives its commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spend {
    pub class: u16,
    pub epoch: u64,
    pub tag: Tag,
    /// The commitment of the key that signs the cell.
    pub holder: Hash,
    pub signature: OneTimeSignature,
}

impl Spend {
    pub const LEN: usize = 2 + 8 + Tag::LEN + 32 + OneTimeSignature::LEN;

    fn digest(class: u16, epoch: u64, tag: Tag, holder: &Hash) -> Hash {
        sha3_256(&[
            SPEND,
            &class.to_le_bytes(),
            &epoch.to_le_bytes(),
            &tag.encode(),
            holder,
        ])
    }

    /// Sign with the listed key, which is spent as a signing key by this.
    pub fn new(class: u16, epoch: u64, listed: OneTimeKey, tag: Tag, holder: Hash) -> Self {
        Self {
            class,
            epoch,
            tag,
            holder,
            signature: listed.sign(&Self::digest(class, epoch, tag, &holder)),
        }
    }

    /// The commitment of the key that signed, if the signature is one.
    pub fn listed(&self) -> Option<Hash> {
        let digest = Self::digest(self.class, self.epoch, self.tag, &self.holder);
        self.signature.holder_for(&digest)
    }

    /// The funding reference that a receipt binds.
    pub fn reference(&self) -> Hash {
        sha3_256(&[b"pqtr/v2/admission-spend-ref", &self.encode()])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.class.to_le_bytes().to_vec();
        out.extend(self.epoch.to_le_bytes());
        out.extend(self.tag.encode());
        out.extend(self.holder);
        out.extend(self.signature.encode());
        out
    }

    pub fn decode(mut data: &[u8]) -> Result<Self, Error> {
        let b = &mut data;
        let read = |b: &mut &[u8]| {
            let class = u16::from_le_bytes(take(b)?);
            let epoch = u64::from_le_bytes(take(b)?);
            let tag = Tag::read(b)?;
            let holder = take(b)?;
            let signature = OneTimeSignature::read(b)?;
            Some(Self {
                class,
                epoch,
                tag,
                holder,
                signature,
            })
        };
        read(b)
            .filter(|_| b.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

/// The chain's list of admission keys of one class and epoch, and which of
/// them are spent.
pub struct KeyList {
    class: u16,
    epoch: u64,
    /// Ascending and distinct.
    keys: Vec<Hash>,
    spent: Vec<bool>,
    /// Posted spends that have not been charged, by reference.
    posted: BTreeMap<Hash, (usize, Spend)>,
}

impl KeyList {
    /// Open every hidden value of the epoch's purchases of this class and
    /// list the commitments in ascending order. A commitment that opens
    /// twice is one key.
    pub fn mint(
        class: u16,
        epoch: u64,
        purchases: &[Purchase],
        mint: &mut dyn Mint,
    ) -> Result<Self, Error> {
        if purchases
            .iter()
            .any(|p| p.class != class || p.epoch != epoch)
        {
            return Err(Error::InvalidAccess);
        }
        let hidden: Vec<&[u8]> = purchases
            .iter()
            .flat_map(|p| p.hidden.iter().map(Vec::as_slice))
            .collect();
        let mut keys = mint.open(&hidden)?;
        keys.sort_unstable();
        keys.dedup();
        Ok(Self {
            class,
            epoch,
            spent: vec![false; keys.len()],
            keys,
            posted: BTreeMap::new(),
        })
    }

    pub fn keys(&self) -> &[Hash] {
        &self.keys
    }

    /// A buyer's check after the mint: its key is listed.
    pub fn contains(&self, commitment: &Hash) -> bool {
        self.keys.binary_search(commitment).is_ok()
    }

    pub fn unspent(&self) -> usize {
        self.spent.iter().filter(|s| !**s).count()
    }

    /// Record a spend: the key that signed it is listed here and unspent.
    /// Returns the reference for the receipt. The key is not spent yet.
    pub fn post(&mut self, spend: Spend) -> Result<Hash, Error> {
        if spend.class != self.class || spend.epoch != self.epoch {
            return Err(Error::NotListed);
        }
        let listed = spend.listed().ok_or(Error::BadSignature)?;
        let at = self
            .keys
            .binary_search(&listed)
            .map_err(|_| Error::NotListed)?;
        if self.spent[at] {
            return Err(Error::KeySpent);
        }
        let reference = spend.reference();
        self.posted.insert(reference, (at, spend));
        Ok(reference)
    }
}

/// A reservation is paid by a posted spend that names its tag and holder.
/// The key is spent here, when the chain records the reservation, so a
/// reservation that is refused costs nothing.
impl Funding for KeyList {
    fn charge(&mut self, reservation: &Reservation, reference: &Hash) -> Result<(), Error> {
        let (at, spend) = self.posted.get(reference).ok_or(Error::Unfunded)?;
        if self.spent[*at] {
            return Err(Error::KeySpent);
        }
        if spend.tag != reservation.ticket.tag || spend.holder != reservation.holder {
            return Err(Error::Unfunded);
        }
        self.spent[*at] = true;
        self.posted.remove(reference);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cell, Epoch, Formula, Master, Roster, Slot, Ticket, TicketRelease};
    use pqtr_core::keccak;

    const TAG: Tag = Tag::round(Slot {
        chain_id: 3,
        epoch: 4,
        round: 9,
        outcome: 0,
    });
    const BITS: u8 = 2;
    const CLASS: Class = Class { id: 1, payload: 40 };
    const EPOCH: u64 = 4;

    struct Members {
        masters: Vec<Master>,
        epochs: Vec<Epoch>,
    }

    fn members() -> Members {
        let masters: Vec<Master> = (1u8..=3)
            .map(|b| Master::from_secret(Zeroizing::new([b; 32])))
            .collect();
        let epochs = masters
            .iter()
            .zip(0u32..)
            .map(|(m, id)| m.commit_ticketed(id, &[], &[(TAG, BITS)]).unwrap())
            .collect();
        Members { masters, epochs }
    }

    impl Members {
        fn access(&self, ticket: Ticket) -> Access {
            let keys: Vec<_> = self
                .epochs
                .iter()
                .map(|e| (e.commitment(), e.publish_ticket(ticket).unwrap()))
                .collect();
            let roster = Roster::ticketed(ticket, &keys).unwrap();
            Access::new(vec![roster], &Formula::roster(0, 2, 3)).unwrap()
        }
        fn releases(&self, included: &[u32]) -> Vec<TicketRelease> {
            self.masters
                .iter()
                .zip(&self.epochs)
                .map(|(m, e)| m.ticket_release(e, TAG, included).unwrap())
                .collect()
        }
    }

    fn key(label: &[u8], i: usize) -> OneTimeKey {
        OneTimeKey::from_seed(Zeroizing::new(keccak(&[label, &[i as u8]])))
    }

    /// One order as its maker prepares it: the listed key, the key that
    /// signs the cell, the payload and the sealing key. Nothing in it
    /// names an account.
    struct Order {
        payload: Vec<u8>,
        sealing: [u8; 32],
    }

    fn orders() -> Vec<Order> {
        (0..4usize)
            .map(|i| Order {
                payload: vec![i as u8; 7 * i],
                sealing: keccak(&[b"sealing", &[i as u8]]),
            })
            .collect()
    }

    /// Which account posts each of the four hidden keys: the first buys
    /// two, the others one each.
    const ACCOUNTS: [u8; 4] = [0xa, 0xa, 0xb, 0xc];

    /// A mint that hides nothing: the control.
    struct Clear;
    impl Mint for Clear {
        fn hide(&mut self, commitment: &Hash, _: &[u8; 32]) -> Result<Vec<u8>, Error> {
            Ok(commitment.to_vec())
        }
        fn open(&mut self, hidden: &[&[u8]]) -> Result<Vec<Hash>, Error> {
            Ok(hidden.iter().map(|h| (*h).try_into().unwrap()).collect())
        }
    }

    /// Everything public from the purchases to the cells, as bytes, when
    /// the key posted in slot s is order `owner[s]`'s and is hidden with
    /// `coins[s]`. The orders act in their own fixed sequence.
    fn view(
        m: &Members,
        owner: &[usize; 4],
        coins: &[[u8; 32]; 4],
        mint: &mut dyn Mint,
    ) -> Vec<u8> {
        let orders = orders();
        let mut out = Vec::new();
        let mut purchases: Vec<Purchase> = Vec::new();
        for (slot, account) in ACCOUNTS.iter().enumerate() {
            let listed = key(b"listed", owner[slot]).holder();
            let hidden = mint.hide(&listed, &coins[slot]).unwrap();
            match purchases.last_mut() {
                Some(p) if p.account == [*account; 32] => p.hidden.push(hidden),
                _ => purchases.push(Purchase {
                    account: [*account; 32],
                    class: CLASS.id,
                    epoch: EPOCH,
                    hidden: vec![hidden],
                }),
            }
        }
        for p in &purchases {
            out.extend(p.account);
            out.push(p.hidden.len() as u8);
            p.hidden.iter().for_each(|h| out.extend(h));
        }
        let mut list = KeyList::mint(CLASS.id, EPOCH, &purchases, mint).unwrap();
        list.keys().iter().for_each(|k| out.extend(k));
        for (i, order) in orders.iter().enumerate() {
            let signer = key(b"cell", i);
            let spend = Spend::new(CLASS.id, EPOCH, key(b"listed", i), TAG, signer.holder());
            out.extend(spend.encode());
            let reference = list.post(spend).unwrap();
            let reservation = Reservation {
                ticket: Ticket::new(TAG, BITS, i as u32).unwrap(),
                holder: signer.holder(),
            };
            list.charge(&reservation, &reference).unwrap();
            out.extend(reference);
            let access = m.access(reservation.ticket);
            let padded = CLASS.pad(&order.payload).unwrap();
            let ct = access
                .seal(b"lane", &padded, &order.sealing, None, None)
                .unwrap();
            CLASS.check(&access, &ct).unwrap();
            out.extend(Cell::new(reservation, signer, ct).unwrap().encode());
        }
        assert_eq!(list.unspent(), 0);
        out
    }

    fn permutations() -> Vec<[usize; 4]> {
        let mut out = Vec::new();
        for a in 0..4 {
            for b in 0..4 {
                for c in 0..4 {
                    for d in 0..4 {
                        let p = [a, b, c, d];
                        if (0..4).all(|x| p.contains(&x)) {
                            out.push(p);
                        }
                    }
                }
            }
        }
        out
    }

    /// The exact statement, at four keys and three accounts: for uniform
    /// pads, the public view (purchases, key list, spends, reservations and
    /// cells, every byte) has the same distribution whichever account
    /// bought whichever order's key.
    ///
    /// Proof by enumeration and a bijection. For each of the 24 ways to
    /// give the four orders' keys to the four purchase slots, the map
    /// pad[s] -> pad[s] ^ c[s] ^ c[owner[s]] is a bijection of the pad
    /// space, and under it the view is byte for byte the view of the
    /// identity assignment. So every assignment gives every view with the
    /// same probability. The second half shows that the comparison can
    /// fail: without the pad all 24 views differ.
    #[test]
    fn a_cell_and_its_reservation_do_not_reveal_the_buyer() {
        let m = members();
        let c: Vec<Hash> = (0..4).map(|i| key(b"listed", i).holder()).collect();
        let pads: [[u8; 32]; 4] = std::array::from_fn(|s| keccak(&[b"pad", &[s as u8]]));
        let identity = [0, 1, 2, 3];
        let reference = view(&m, &identity, &pads, &mut PadMint::default());
        let all = permutations();
        assert_eq!(all.len(), 24);
        for owner in &all {
            let coupled: [[u8; 32]; 4] = std::array::from_fn(|s| {
                std::array::from_fn(|i| pads[s][i] ^ c[s][i] ^ c[owner[s]][i])
            });
            // The coupling is its own inverse on the pad space.
            let back: [[u8; 32]; 4] = std::array::from_fn(|s| {
                std::array::from_fn(|i| coupled[s][i] ^ c[s][i] ^ c[owner[s]][i])
            });
            assert_eq!(back, pads);
            let seen = view(&m, owner, &coupled, &mut PadMint::default());
            assert!(seen == reference, "owner {owner:?}");
        }
        // The control: with keys posted in the clear, every assignment is
        // told apart from every other.
        let clear: Vec<Vec<u8>> = all
            .iter()
            .map(|owner| view(&m, owner, &pads, &mut Clear))
            .collect();
        for (i, a) in clear.iter().enumerate() {
            for b in &clear[..i] {
                assert!(a != b);
            }
        }
        // And the cells themselves are the same in both: only the
        // purchases differ.
        let cells = reference.len() - (3 * 33 + 4 * 32) - 4 * 32;
        assert!(
            clear
                .iter()
                .all(|v| v[v.len() - cells..] == reference[reference.len() - cells..])
        );
    }

    /// Every cell of a class under one policy has one length, whatever its
    /// payload, and a ciphertext of another length is not a cell of it.
    #[test]
    fn a_class_fixes_the_length_of_a_cell() {
        let m = members();
        let ticket = Ticket::new(TAG, BITS, 1).unwrap();
        let access = m.access(ticket);
        let releases = m.releases(&[1]);
        let len = CLASS.sealed_len(&access);
        for payload in [&b""[..], b"x", &[7u8; 40]] {
            let ct = CLASS.seal(&access, b"lane", payload).unwrap();
            assert_eq!(ct.len(), len);
            assert_eq!(CLASS.check(&access, &ct), Ok(()));
            assert_eq!(
                CLASS.open(&access, b"lane", &ct, &releases).unwrap(),
                payload
            );
        }
        assert_eq!(
            CLASS.seal(&access, b"lane", &[0u8; 41]).err(),
            Some(Error::InvalidAccess)
        );
        // Sealed without the class's padding: another length, refused
        // before anything is opened.
        let bare = access.encrypt(b"lane", b"x").unwrap();
        assert_ne!(bare.len(), len);
        assert_eq!(CLASS.check(&access, &bare), Err(Error::InvalidEncoding));
        assert_eq!(
            CLASS.open(&access, b"lane", &bare, &releases).err(),
            Some(Error::InvalidEncoding)
        );
        // The right length with a frame that is not the class's.
        let mut frame = CLASS.pad(b"abc").unwrap().to_vec();
        assert_eq!(CLASS.unpad(&frame).unwrap(), b"abc");
        frame[43] = 1;
        assert_eq!(CLASS.unpad(&frame).err(), Some(Error::InvalidEncoding));
        frame[43] = 0;
        frame[0] = 41;
        assert_eq!(CLASS.unpad(&frame).err(), Some(Error::InvalidEncoding));
        assert_eq!(CLASS.unpad(&frame[1..]).err(), Some(Error::InvalidEncoding));
        let other = Class { id: 2, payload: 41 };
        assert_ne!(other.sealed_len(&access), len);
    }

    fn listed(mint: &mut dyn Mint, keys: &[Hash]) -> KeyList {
        let hidden = keys
            .iter()
            .zip(0u8..)
            .map(|(k, i)| mint.hide(k, &[i; 32]).unwrap())
            .collect();
        let purchase = Purchase {
            account: [1; 32],
            class: CLASS.id,
            epoch: EPOCH,
            hidden,
        };
        KeyList::mint(CLASS.id, EPOCH, &[purchase], mint).unwrap()
    }

    /// A listed key pays for one reservation: the one whose tag and holder
    /// it signed. A refused charge spends nothing.
    #[test]
    fn a_listed_key_pays_once_and_for_what_it_signed() {
        let holder = key(b"cell", 0).holder();
        let commitments: Vec<Hash> = (0..3).map(|i| key(b"listed", i).holder()).collect();
        let mut list = listed(&mut PadMint::default(), &commitments);
        assert_eq!(list.unspent(), 3);
        let ticket = Ticket::new(TAG, BITS, 0).unwrap();
        let reservation = Reservation { ticket, holder };
        let spend = Spend::new(CLASS.id, EPOCH, key(b"listed", 0), TAG, holder);
        assert_eq!(spend.listed(), Some(commitments[0]));
        let wire = spend.encode();
        assert_eq!(wire.len(), Spend::LEN);
        assert_eq!(Spend::decode(&wire).unwrap(), spend);
        assert!(Spend::decode(&wire[1..]).is_err());

        // Not listed: an unlisted key, another class or epoch, and a spend
        // whose holder or tag was changed after signing.
        let stranger = Spend::new(CLASS.id, EPOCH, key(b"stranger", 0), TAG, holder);
        assert_eq!(list.post(stranger), Err(Error::NotListed));
        for (class, epoch) in [(CLASS.id + 1, EPOCH), (CLASS.id, EPOCH + 1)] {
            let s = Spend::new(class, epoch, key(b"listed", 0), TAG, holder);
            assert_eq!(list.post(s), Err(Error::NotListed));
        }
        let mut taken = spend.clone();
        taken.holder = key(b"thief", 0).holder();
        assert!(matches!(
            list.post(taken),
            Err(Error::NotListed | Error::BadSignature)
        ));
        let mut moved = spend.clone();
        moved.tag = Tag::round(Slot {
            round: 10,
            ..TAG.slot
        });
        assert!(matches!(
            list.post(moved),
            Err(Error::NotListed | Error::BadSignature)
        ));

        let reference = list.post(spend.clone()).unwrap();
        assert_eq!(reference, spend.reference());
        // Posting spends nothing.
        assert_eq!(list.unspent(), 3);
        // The charge is for the reservation the spend names.
        assert_eq!(list.charge(&reservation, &[0; 32]), Err(Error::Unfunded));
        let other_holder = Reservation {
            ticket,
            holder: key(b"thief", 0).holder(),
        };
        assert_eq!(list.charge(&other_holder, &reference), Err(Error::Unfunded));
        let other_tag = Reservation {
            ticket: Ticket::new(
                Tag::round(Slot {
                    round: 10,
                    ..TAG.slot
                }),
                BITS,
                0,
            )
            .unwrap(),
            holder,
        };
        assert_eq!(list.charge(&other_tag, &reference), Err(Error::Unfunded));
        assert_eq!(list.unspent(), 3);
        assert_eq!(list.charge(&reservation, &reference), Ok(()));
        assert_eq!(list.unspent(), 2);
        // Once.
        assert_eq!(list.charge(&reservation, &reference), Err(Error::Unfunded));
        assert_eq!(list.post(spend), Err(Error::KeySpent));

        // A key that signs two spends pays for the first that is charged.
        let (h1, h2) = (key(b"cell", 1).holder(), key(b"cell", 2).holder());
        let first = list
            .post(Spend::new(CLASS.id, EPOCH, key(b"listed", 1), TAG, h1))
            .unwrap();
        let second = list
            .post(Spend::new(CLASS.id, EPOCH, key(b"listed", 1), TAG, h2))
            .unwrap();
        let r = |index, holder| Reservation {
            ticket: Ticket::new(TAG, BITS, index).unwrap(),
            holder,
        };
        assert_eq!(list.charge(&r(2, h2), &second), Ok(()));
        assert_eq!(list.charge(&r(1, h1), &first), Err(Error::KeySpent));
        assert_eq!(list.unspent(), 1);
    }

    /// The list is the set of opened commitments in ascending order. A
    /// hidden value that is posted twice, was never hidden by this mint,
    /// or was opened before adds nothing.
    #[test]
    fn a_mint_lists_each_key_once_and_in_order() {
        let commitments: Vec<Hash> = (0..5).map(|i| key(b"listed", i).holder()).collect();
        let mut sorted = commitments.clone();
        sorted.sort_unstable();
        let purchase = |hidden: Vec<Vec<u8>>| Purchase {
            account: [1; 32],
            class: CLASS.id,
            epoch: EPOCH,
            hidden,
        };

        let mut pad = PadMint::default();
        let mut hidden: Vec<Vec<u8>> = commitments
            .iter()
            .zip(0u8..)
            .map(|(k, i)| pad.hide(k, &[i; 32]).unwrap())
            .collect();
        // A hidden value is the commitment under its pad and nothing else.
        assert_eq!(hidden[1].len(), 32);
        assert_ne!(hidden[1], commitments[1]);
        let copied = hidden[0].clone();
        hidden.push(copied);
        hidden.push(vec![9; 32]);
        hidden.push(vec![9; 5]);
        let list = KeyList::mint(CLASS.id, EPOCH, &[purchase(hidden.clone())], &mut pad).unwrap();
        assert_eq!(list.keys(), sorted);
        assert!(commitments.iter().all(|k| list.contains(k)));
        assert!(!list.contains(&[9; 32]));
        // The pads are gone: the same values open nothing again.
        let again = KeyList::mint(CLASS.id, EPOCH, &[purchase(hidden)], &mut pad).unwrap();
        assert!(again.keys().is_empty());
        // Whatever a mint returns, a commitment is listed once.
        let twice = purchase(vec![
            commitments[3].to_vec(),
            commitments[1].to_vec(),
            commitments[3].to_vec(),
        ]);
        let list = KeyList::mint(CLASS.id, EPOCH, &[twice], &mut Clear).unwrap();
        let mut two = vec![commitments[1], commitments[3]];
        two.sort_unstable();
        assert_eq!(list.keys(), two);
        // A purchase of another class or epoch is not this list's.
        let mut foreign = purchase(Vec::new());
        foreign.epoch += 1;
        assert!(KeyList::mint(CLASS.id, EPOCH, &[foreign], &mut pad).is_err());

        // The cascade: the same list whatever the order of the purchases.
        let mixers = |tag: u8| Cascade {
            mixers: (0..3u8).map(|i| Mixer::from_seed(&[tag + i; 64])).collect(),
        };
        let wrap = |cascade: &mut Cascade| -> Vec<Vec<u8>> {
            commitments
                .iter()
                .zip(0u8..)
                .map(|(k, i)| cascade.hide(k, &[i; 32]).unwrap())
                .collect()
        };
        let mut cascade = mixers(1);
        let hidden = wrap(&mut cascade);
        assert!(hidden.iter().all(|h| h.len() == cascade.hidden_len()));
        let mut reversed = hidden.clone();
        reversed.reverse();
        reversed.push(hidden[2].clone());
        reversed.push(vec![3; cascade.hidden_len()]);
        let mut bent = hidden[4].clone();
        bent[cascade.hidden_len() - 1] ^= 1;
        let list = KeyList::mint(CLASS.id, EPOCH, &[purchase(reversed)], &mut cascade).unwrap();
        assert_eq!(list.keys(), sorted);
        // One batch per key: a replay into the same mixers opens nothing.
        let replay = KeyList::mint(CLASS.id, EPOCH, &[purchase(hidden)], &mut cascade).unwrap();
        assert!(replay.keys().is_empty());
        // A value with one changed byte is dropped, the rest is listed.
        let mut cascade = mixers(1);
        let mut hidden = wrap(&mut cascade);
        hidden[4] = bent;
        let list = KeyList::mint(CLASS.id, EPOCH, &[purchase(hidden)], &mut cascade).unwrap();
        assert_eq!(list.keys().len(), 4);
        assert!(!list.contains(&commitments[4]));

        // A mixer that drops one item and puts one of its own in its
        // place: the buyer whose key is missing sees it. What each mixer
        // hands on is sorted, so its order says nothing of its input's.
        let mut cascade = mixers(1);
        let hidden = wrap(&mut cascade);
        let own = key(b"mixer", 0).holder();
        let mut inner = mixers(1);
        inner.mixers.remove(0);
        let planted = inner.hide(&own, &[0; 32]).unwrap();
        let mut batch = cascade.mixers[0].peel(&hidden);
        assert!(batch.windows(2).all(|p| p[0] < p[1]));
        batch[0] = planted;
        for mixer in &mut cascade.mixers[1..] {
            batch = mixer.peel(&batch);
            assert!(batch.windows(2).all(|p| p[0] < p[1]));
        }
        assert_eq!(batch.len(), 5);
        let missing = commitments
            .iter()
            .filter(|k| !batch.contains(&k.to_vec()))
            .count();
        assert_eq!(missing, 1);
        assert!(batch.contains(&own.to_vec()));
        // A mixer key that is not an ML-KEM key is refused by the buyer.
        let mut broken = mixers(1);
        broken.mixers[1].public = [0xff; 1184];
        assert_eq!(
            broken.hide(&commitments[0], &[0; 32]).err(),
            Some(Error::InvalidKey)
        );
    }
}
