//! One-time hash-based signatures for admission keys: WOTS+C, the
//! Winternitz variant of Hülsing, Kudinov, Ronen and Yogev (SPHINCS+C, §3)
//! in which the signer grinds a salt until the message digest's digits have
//! a fixed sum, so that no checksum chains are signed.
//!
//! Parameters: chain values of n = 24 bytes, w = 256, a 24-byte digest read
//! as 24 base-256 digits, digit sum fixed at 24 · 255 / 2 = 3,060. A
//! signature is the public seed, an 8-byte salt and 24 chain values, 608
//! bytes; verification costs 3,060 chain steps, one digest and one Keccak.
//!
//! Why the fixed sum is the checksum. From a signature for digits d anyone
//! can walk any chain further, so a verifier that accepted any digest
//! would accept every message whose digits are all at least d's. Among
//! digit vectors with one fixed sum, one that is at least d everywhere is
//! d itself. A forger therefore needs another (salt, message) whose digest
//! is d exactly, or must invert a chain step.
//!
//! Every chain step is X(`pqtr/v2/ots-chain` || P || chain || step || x)
//! with the key's public seed P, so chain values of different keys and
//! positions never meet. The 32-byte holder is H(`pqtr/v2/ots-key` || P ||
//! the 24 chain ends): a verifier rebuilds it from the signature and the
//! message and compares, so the public key never travels.
//!
//! One key signs once. [OneTimeKey::sign] consumes the key; a caller that
//! restores the same seed and signs a second message gives up the key.
//!
//! The parameters above are [Winternitz::W256], the admission keys'. Votes
//! are checked by every validator at every height, where chain steps cost
//! more than bytes, and use w = 16 or 32 ([Winternitz]): the digest is
//! then read as 48 base-16 or 39 base-32 digits (192 or 195 bits) with the
//! digit sum fixed at ⌊chains·(w − 1)/2⌋ = 360 or 604, and a signature is
//! 1,184 or 968 bytes. A key's public seed carries the parameter (for w =
//! 256 it is derived exactly as before), so keys and chain values of
//! different parameters never meet.
use crate::{Error, random};
use pqtr_core::{Hash, keccak, shake256, take};
use zeroize::Zeroizing;

/// Bytes per chain value and of the public seed.
const N: usize = 24;

type Value = [u8; N];

/// The Winternitz parameter w of a key: chains of w positions, the digest
/// read in base w.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Winternitz {
    /// w = 16: 48 chains, digit sum 360, 1,184-byte signatures.
    W16,
    /// w = 32: 39 chains, digit sum 604, 968-byte signatures.
    W32,
    /// w = 256: 24 chains, digit sum 3,060, 608-byte signatures.
    W256,
}

impl Winternitz {
    /// log2 w.
    pub const fn log_w(self) -> u32 {
        match self {
            Self::W16 => 4,
            Self::W32 => 5,
            Self::W256 => 8,
        }
    }
    /// Digits of a digest of at least 192 bits.
    pub const fn chains(self) -> usize {
        (192 + self.log_w() as usize - 1) / self.log_w() as usize
    }
    /// The last position of a chain, w − 1.
    pub const fn top(self) -> u8 {
        ((1u32 << self.log_w()) - 1) as u8
    }
    /// The fixed digit sum.
    pub const fn sum(self) -> u32 {
        self.chains() as u32 * self.top() as u32 / 2
    }
    /// Bytes of a signature: public seed, salt, one value per chain.
    pub const fn signature_len(self) -> usize {
        N + 8 + N * self.chains()
    }
    /// Chain steps a verifier walks: the digit sum's complement.
    pub const fn verify_steps(self) -> u32 {
        self.chains() as u32 * self.top() as u32 - self.sum()
    }
}

fn step(public: &Value, chain: usize, at: u8, x: &Value) -> Value {
    let mut out = [0; N];
    shake256(
        &[b"pqtr/v2/ots-chain", public, &[chain as u8, at], x],
        &mut out,
    );
    out
}

/// Walk chain `chain` from position `from` to position `to`.
fn walk(public: &Value, chain: usize, from: u8, to: u8, x: &Value) -> Value {
    (from..to).fold(*x, |v, at| step(public, chain, at, &v))
}

fn digits(w: Winternitz, public: &Value, salt: u64, msg: &Hash) -> Vec<u8> {
    let mut d = [0u8; 25];
    let bytes = (w.chains() * w.log_w() as usize).div_ceil(8);
    shake256(
        &[b"pqtr/v2/ots-digest", public, &salt.to_le_bytes(), msg],
        &mut d[..bytes],
    );
    if w == Winternitz::W256 {
        return d[..bytes].to_vec();
    }
    let lw = w.log_w() as usize;
    (0..w.chains())
        .map(|c| {
            (0..lw).fold(0u8, |acc, b| {
                let at = c * lw + b;
                acc | ((d[at / 8] >> (at % 8)) & 1) << b
            })
        })
        .collect()
}

fn sum(d: &[u8]) -> u32 {
    d.iter().map(|&x| u32::from(x)).sum()
}

fn commit(public: &Value, ends: &[Value]) -> Hash {
    keccak(&[b"pqtr/v2/ots-key", public, ends.as_flattened()])
}

/// A one-time signing key. The holder it commits to is the 32-byte name a
/// ticket is reserved under, or a vote position's committed key.
pub struct OneTimeKey {
    seed: Zeroizing<[u8; 32]>,
    public: Value,
    w: Winternitz,
}

impl OneTimeKey {
    /// A fresh admission key, w = 256.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_seed(random()?))
    }

    /// The admission key of a seed, w = 256.
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        Self::with_parameter(seed, Winternitz::W256)
    }

    /// The key of a seed for Winternitz parameter `w`.
    pub fn with_parameter(seed: Zeroizing<[u8; 32]>, w: Winternitz) -> Self {
        let mut public = [0; N];
        match w {
            Winternitz::W256 => shake256(&[b"pqtr/v2/ots-public-seed", &*seed], &mut public),
            _ => shake256(
                &[b"pqtr/v2/ots-public-seed", &*seed, &[w.log_w() as u8]],
                &mut public,
            ),
        }
        Self { seed, public, w }
    }

    pub fn parameter(&self) -> Winternitz {
        self.w
    }

    fn secret(&self, chain: usize) -> Zeroizing<Value> {
        let mut x = Zeroizing::new([0; N]);
        shake256(
            &[b"pqtr/v2/ots-secret", &*self.seed, &[chain as u8]],
            &mut *x,
        );
        x
    }

    /// The commitment to this key's public seed and chain ends: chains ·
    /// (w − 1) chain steps (6,120 at w = 256, 720 at w = 16).
    pub fn holder(&self) -> Hash {
        let top = self.w.top();
        let ends: Vec<Value> = (0..self.w.chains())
            .map(|i| walk(&self.public, i, 0, top, &self.secret(i)))
            .collect();
        commit(&self.public, &ends)
    }

    /// Sign one 32-byte message, and give up the key.
    pub fn sign(self, msg: &Hash) -> OneTimeSignature {
        let target = self.w.sum();
        let salt = (0u64..)
            .find(|&s| sum(&digits(self.w, &self.public, s, msg)) == target)
            .expect("a salt with the fixed digit sum");
        self.sign_with(msg, salt)
    }

    /// The chains at the digest's digits for a chosen salt, whatever its
    /// digit sum. Tests use it to make signatures the verifier must refuse.
    pub(crate) fn sign_with(&self, msg: &Hash, salt: u64) -> OneTimeSignature {
        let d = digits(self.w, &self.public, salt, msg);
        OneTimeSignature {
            w: self.w,
            public: self.public,
            salt,
            chains: (0..self.w.chains())
                .map(|i| walk(&self.public, i, 0, d[i], &self.secret(i)))
                .collect(),
        }
    }
}

/// A one-time signature: the key's public seed, the salt, and one value
/// per chain. The parameter is not on the wire: the verifier takes it from
/// where the key is committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimeSignature {
    pub w: Winternitz,
    pub public: [u8; N],
    pub salt: u64,
    pub chains: Vec<[u8; N]>,
}

impl OneTimeSignature {
    /// The length of an admission signature (w = 256).
    pub const LEN: usize = Winternitz::W256.signature_len();

    /// The holder this signature on `msg` commits to, or None if the
    /// digest's digits do not have the fixed sum.
    pub fn holder_for(&self, msg: &Hash) -> Option<Hash> {
        if self.chains.len() != self.w.chains() {
            return None;
        }
        let d = digits(self.w, &self.public, self.salt, msg);
        if sum(&d) != self.w.sum() {
            return None;
        }
        let top = self.w.top();
        let ends: Vec<Value> = (0..self.w.chains())
            .map(|i| walk(&self.public, i, d[i], top, &self.chains[i]))
            .collect();
        Some(commit(&self.public, &ends))
    }

    pub fn verify(&self, holder: &Hash, msg: &Hash) -> bool {
        self.holder_for(msg) == Some(*holder)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.w.signature_len());
        out.extend(self.public);
        out.extend(self.salt.to_le_bytes());
        out.extend(self.chains.as_flattened());
        out
    }

    /// An admission signature (w = 256).
    pub(crate) fn read(b: &mut &[u8]) -> Option<Self> {
        Self::read_with(b, Winternitz::W256)
    }

    pub(crate) fn read_with(b: &mut &[u8], w: Winternitz) -> Option<Self> {
        let public = take(b)?;
        let salt = u64::from_le_bytes(take(b)?);
        let chains = (0..w.chains())
            .map(|_| take(b))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            w,
            public,
            salt,
            chains,
        })
    }

    /// An admission signature (w = 256).
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        Self::decode_with(data, Winternitz::W256)
    }

    pub fn decode_with(mut data: &[u8], w: Winternitz) -> Result<Self, Error> {
        Self::read_with(&mut data, w)
            .filter(|_| data.is_empty())
            .ok_or(Error::InvalidEncoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: Winternitz = Winternitz::W256;

    fn key(b: u8) -> OneTimeKey {
        OneTimeKey::from_seed(Zeroizing::new([b; 32]))
    }

    #[test]
    fn signs_once_and_verifies() {
        let msg = keccak(&[b"cell"]);
        let holder = key(1).holder();
        let sig = key(1).sign(&msg);
        assert_eq!(sum(&digits(W, &sig.public, sig.salt, &msg)), W.sum());
        assert!(sig.verify(&holder, &msg));
        assert_eq!(OneTimeSignature::decode(&sig.encode()).unwrap(), sig);
        assert_eq!(sig.encode().len(), 608);
        assert!(OneTimeSignature::decode(&sig.encode()[1..]).is_err());
        // Another message, another holder, any changed byte.
        assert!(!sig.verify(&holder, &keccak(&[b"other"])));
        assert!(!sig.verify(&key(2).holder(), &msg));
        let wire = sig.encode();
        for i in 0..wire.len() {
            let mut bent = wire.clone();
            bent[i] ^= 1;
            let bent = OneTimeSignature::decode(&bent).unwrap();
            assert!(!bent.verify(&holder, &msg), "byte {i}");
        }
    }

    /// The fixed sum is the checksum: a signature with the right chains for
    /// its own digest, by the key's owner, is still refused when the
    /// digits do not have the fixed sum. Walking one chain of a valid
    /// signature further moves its digit, and is refused too.
    #[test]
    fn digit_sum_is_enforced() {
        let msg = keccak(&[b"cell"]);
        let k = key(3);
        let holder = k.holder();
        let off = (0u64..)
            .find(|&s| sum(&digits(W, &k.public, s, &msg)) < W.sum())
            .unwrap();
        let low = k.sign_with(&msg, off);
        assert_eq!(low.holder_for(&msg), None);
        assert!(!low.verify(&holder, &msg));
        let good = k.sign(&msg);
        assert!(good.verify(&holder, &msg));
        let d = digits(W, &good.public, good.salt, &msg);
        let i = (0..W.chains()).find(|&i| d[i] < W.top()).unwrap();
        let mut pushed = good.clone();
        pushed.chains[i] = step(&good.public, i, d[i], &good.chains[i]);
        assert!(!pushed.verify(&holder, &msg));
    }

    /// Every parameter: sizes and counts as documented, a signature
    /// verifies for its own message and holder only, and a key of one
    /// parameter is not a key of another.
    #[test]
    fn every_parameter_signs_and_verifies() {
        let expected = [
            (Winternitz::W16, 48, 360, 1184),
            (Winternitz::W32, 39, 604, 968),
            (Winternitz::W256, 24, 3060, 608),
        ];
        let msg = keccak(&[b"vote"]);
        let mut holders = Vec::new();
        for (w, chains, digit_sum, len) in expected {
            assert_eq!(
                (w.chains(), w.sum(), w.signature_len()),
                (chains, digit_sum, len)
            );
            let k = || OneTimeKey::with_parameter(Zeroizing::new([4; 32]), w);
            let holder = k().holder();
            let sig = k().sign(&msg);
            assert_eq!(sig.encode().len(), len);
            assert!(sig.verify(&holder, &msg));
            assert!(!sig.verify(&holder, &keccak(&[b"other"])));
            assert_eq!(
                OneTimeSignature::decode_with(&sig.encode(), w).unwrap(),
                sig
            );
            assert!(OneTimeSignature::decode_with(&sig.encode()[1..], w).is_err());
            let d = digits(w, &sig.public, sig.salt, &msg);
            assert_eq!(d.len(), chains);
            assert!(d.iter().all(|&x| x <= w.top()));
            // Read under another parameter, the bytes verify for nothing.
            for (other, ..) in expected.iter().filter(|e| e.0 != w) {
                if let Ok(s) = OneTimeSignature::decode_with(&sig.encode(), *other) {
                    assert!(!s.verify(&holder, &msg));
                }
            }
            // A signature with a chain missing is refused, not read past.
            let mut short = sig.clone();
            short.chains.pop();
            assert_eq!(short.holder_for(&msg), None);
            holders.push(holder);
        }
        // One seed under two parameters: two public seeds, so no chain
        // value of one key is a chain value of the other.
        let seed = || Zeroizing::new([4; 32]);
        let publics: Vec<_> = [Winternitz::W16, Winternitz::W32, Winternitz::W256]
            .map(|w| OneTimeKey::with_parameter(seed(), w).public)
            .to_vec();
        assert!(publics[0] != publics[1] && publics[1] != publics[2] && publics[0] != publics[2]);
        holders.sort_unstable();
        holders.dedup();
        assert_eq!(holders.len(), 3);
        // The admission key's derivation did not move.
        assert_eq!(
            OneTimeKey::from_seed(Zeroizing::new([4; 32])).holder(),
            OneTimeKey::with_parameter(Zeroizing::new([4; 32]), Winternitz::W256).holder()
        );
    }

    /// From one signature at digits d the chains can be walked forward, so
    /// a digest that dominates d is signable; with the fixed sum, the only
    /// such digest is d itself. Checked by walking every chain of a valid
    /// signature one step further for each parameter: always refused.
    #[test]
    fn walking_any_chain_forward_is_refused() {
        let msg = keccak(&[b"vote"]);
        for w in [Winternitz::W16, Winternitz::W32, Winternitz::W256] {
            let k = || OneTimeKey::with_parameter(Zeroizing::new([6; 32]), w);
            let holder = k().holder();
            let good = k().sign(&msg);
            let d = digits(w, &good.public, good.salt, &msg);
            for i in (0..w.chains()).filter(|&i| d[i] < w.top()) {
                let mut pushed = good.clone();
                pushed.chains[i] = step(&good.public, i, d[i], &good.chains[i]);
                assert!(!pushed.verify(&holder, &msg), "{w:?} chain {i}");
            }
        }
    }
}
