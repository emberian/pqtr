//! Signed messages, the validator roster and per-validator key material.
//!
//! Every protocol message is a [`Signed<T>`]: a body, the signer's index and an ML-DSA-65
//! signature (`pqtr_core::sig`) over a domain-separated digest of the body and the signer.
//! Blame is derived only from such messages.

use pqtr_core::{Hash, keccak, sig};
use sha3::{Digest, Keccak256};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Incremental keccak with unambiguous framing: every variable-length field is length-prefixed.
pub struct Hasher(Keccak256);

impl Hasher {
    pub fn new(tag: &'static [u8]) -> Self {
        let mut h = Keccak256::default();
        Digest::update(&mut h, (tag.len() as u32).to_le_bytes());
        Digest::update(&mut h, tag);
        Self(h)
    }

    pub fn bytes(mut self, b: &[u8]) -> Self {
        Digest::update(&mut self.0, (b.len() as u64).to_le_bytes());
        Digest::update(&mut self.0, b);
        self
    }

    pub fn hash(mut self, h: &Hash) -> Self {
        Digest::update(&mut self.0, h);
        self
    }

    pub fn u64(mut self, v: u64) -> Self {
        Digest::update(&mut self.0, v.to_le_bytes());
        self
    }

    pub fn u64s(mut self, vals: &[u64]) -> Self {
        Digest::update(&mut self.0, (vals.len() as u64).to_le_bytes());
        let mut buf = [0u8; 8 * 512];
        for chunk in vals.chunks(512) {
            for (i, v) in chunk.iter().enumerate() {
                buf[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
            }
            Digest::update(&mut self.0, &buf[..8 * chunk.len()]);
        }
        self
    }

    pub fn finish(self) -> Hash {
        self.0.finalize().into()
    }
}

/// Counters for the measurements in `docs/reports/pqtr-c1-v2.md`.
pub static SIGN_CALLS: AtomicU64 = AtomicU64::new(0);
/// Signature verifications requested by validators.
pub static VERIFY_CALLS: AtomicU64 = AtomicU64::new(0);
/// Signature verifications actually computed (the result is memoised per message object).
pub static VERIFY_COMPUTED: AtomicU64 = AtomicU64::new(0);

pub struct Roster {
    pub vks: Vec<sig::VerifyKey>,
    /// Hash of all verification keys; identifies the roster.
    pub id: Hash,
}

impl Roster {
    pub fn new(vks: Vec<sig::VerifyKey>) -> Self {
        let mut h = Hasher::new(b"c1v2/roster").u64(vks.len() as u64);
        for vk in &vks {
            h = h.bytes(&vk.bytes());
        }
        Self {
            id: h.finish(),
            vks,
        }
    }

    pub fn n(&self) -> usize {
        self.vks.len()
    }
}

/// A body that can be signed: a context string and a digest binding every field.
pub trait Signable {
    const CTX: &'static [u8];
    fn body_digest(&self) -> Hash;
}

pub struct Signed<T> {
    pub body: T,
    pub signer: usize,
    pub sig: Vec<u8>,
    digest: OnceLock<Hash>,
    verified: OnceLock<(Hash, bool)>,
}

impl<T: Clone> Clone for Signed<T> {
    fn clone(&self) -> Self {
        Self::from_parts(self.body.clone(), self.signer, self.sig.clone())
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Signed<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Signed {{ signer: {}, body: {:?} }}",
            self.signer, self.body
        )
    }
}

impl<T> Signed<T> {
    /// Assemble a message from parts. The signature is not checked here.
    pub fn from_parts(body: T, signer: usize, sig: Vec<u8>) -> Self {
        Self {
            body,
            signer,
            sig,
            digest: OnceLock::new(),
            verified: OnceLock::new(),
        }
    }
}

impl<T: Signable> Signed<T> {
    pub fn sign(body: T, signer: usize, sk: &sig::SigningKey) -> Self {
        let digest = signing_digest(&body, signer);
        SIGN_CALLS.fetch_add(1, Ordering::Relaxed);
        let sig = sk.sign(T::CTX, &digest);
        let out = Self::from_parts(body, signer, sig);
        let _ = out.digest.set(digest);
        out
    }

    /// The signed digest: context, signer and body.
    pub fn digest(&self) -> Hash {
        *self
            .digest
            .get_or_init(|| signing_digest(&self.body, self.signer))
    }

    pub fn verify(&self, roster: &Roster) -> bool {
        VERIFY_CALLS.fetch_add(1, Ordering::Relaxed);
        if let Some((id, ok)) = self.verified.get() {
            if *id == roster.id {
                return *ok;
            }
        }
        let ok = self.signer < roster.n() && {
            VERIFY_COMPUTED.fetch_add(1, Ordering::Relaxed);
            roster.vks[self.signer].verify(T::CTX, &self.digest(), &self.sig)
        };
        let _ = self.verified.set((roster.id, ok));
        ok
    }
}

fn signing_digest<T: Signable>(body: &T, signer: usize) -> Hash {
    keccak(&[
        b"c1v2/signed",
        T::CTX,
        &(signer as u32).to_le_bytes(),
        &body.body_digest(),
    ])
}

/// One ordered pair's chain of envelope keys (`docs/c1/v2/usable.md` E2):
/// `K^(σ+1) = H("c1a/ratchet", K^(σ))` from the pairwise root `K^(0)` of the epoch. The state
/// holds `K^(index)` only; the states below `index` are erased and cannot be computed from it.
#[derive(Clone, PartialEq, Eq)]
pub struct Ratchet {
    pub index: u64,
    pub state: [u8; 32],
}

impl std::fmt::Debug for Ratchet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ratchet {{ index: {} }}", self.index)
    }
}

impl Drop for Ratchet {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.state);
    }
}

fn ratchet_step(k: &[u8; 32]) -> [u8; 32] {
    keccak(&[b"c1a/ratchet", k])
}

impl Ratchet {
    pub fn root(k: [u8; 32]) -> Self {
        Self { index: 0, state: k }
    }

    /// `K^(sigma)`, if it is not erased.
    pub fn at(&self, sigma: u64) -> Option<[u8; 32]> {
        if sigma < self.index {
            return None;
        }
        let mut k = self.state;
        for _ in self.index..sigma {
            k = ratchet_step(&k);
        }
        Some(k)
    }

    /// Move the state to `K^(sigma)` and erase the ones before it. Never moves back.
    pub fn advance_to(&mut self, sigma: u64) {
        if let Some(k) = self.at(sigma) {
            self.state = k;
            self.index = sigma;
        }
    }
}

/// One validator's long-term keys.
pub struct ValidatorKeys {
    pub index: usize,
    pub sig_sk: sig::SigningKey,
    /// `out[j]`: the ratchet of the keys this validator sends to `j` under, from
    /// `K_{index -> j}`.
    pub out: Vec<Ratchet>,
    /// `inn[j]`: the ratchet of the keys `j` sends to this validator under.
    pub inn: Vec<Ratchet>,
}

impl ValidatorKeys {
    /// Erase every outgoing state below `sigma` (a dealer does this once the answer round of
    /// every session below `sigma` is over, `usable.md` E2).
    pub fn advance_out(&mut self, sigma: u64) {
        for r in &mut self.out {
            r.advance_to(sigma);
        }
    }

    /// Move every incoming state to `sigma` (the lowest session a receiver still needs a key
    /// of). Nothing requires a receiver to erase; this keeps the derivations short.
    pub fn advance_in(&mut self, sigma: u64) {
        for r in &mut self.inn {
            r.advance_to(sigma);
        }
    }
}

/// The setup ENP24 §5 assumes, as far as it is still used: a signature key per validator and a
/// pairwise symmetric root per ordered pair. In a deployment `K_{i -> j}` is chosen by `i` and
/// sent to `j` under a KEM with `i`'s signature; here it is derived from `seed` and handed to
/// both ends. The setup signature over a pairwise key is gone: an envelope key is now bound by
/// the commitment in the signed header (`usable.md` E4, E5). Each returned [`ValidatorKeys`]
/// goes to one validator.
pub fn trusted_setup(n: usize, seed: &[u8; 32]) -> (Roster, Vec<ValidatorKeys>) {
    let mut vks = Vec::with_capacity(n);
    let mut keys = Vec::with_capacity(n);
    for i in 0..n {
        let s = SeatSecrets::derive(n, seed, i);
        vks.push(sig::keygen(&s.sig_seed).0);
        keys.push(s.keys());
    }
    (Roster::new(vks), keys)
}

fn setup_sig_seed(seed: &[u8; 32], i: usize) -> [u8; 32] {
    keccak(&[b"c1v2/setup/sig", seed, &(i as u32).to_le_bytes()])
}

fn setup_pair_key(seed: &[u8; 32], from: usize, to: usize) -> [u8; 32] {
    keccak(&[
        b"c1v2/setup/pair",
        seed,
        &(from as u32).to_le_bytes(),
        &(to as u32).to_le_bytes(),
    ])
}

/// What [`trusted_setup`] gives one validator, in a form that can be written to a file and
/// handed to that validator alone: its signing seed and its pairwise roots. The keys are those
/// of [`trusted_setup`] with the same seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatSecrets {
    pub index: usize,
    pub sig_seed: [u8; 32],
    pub pair_out: Vec<[u8; 32]>,
    pub pair_in: Vec<[u8; 32]>,
}

impl SeatSecrets {
    /// Validator `i`'s part of the setup from `seed`.
    pub fn derive(n: usize, seed: &[u8; 32], i: usize) -> Self {
        Self {
            index: i,
            sig_seed: setup_sig_seed(seed, i),
            pair_out: (0..n).map(|j| setup_pair_key(seed, i, j)).collect(),
            pair_in: (0..n).map(|j| setup_pair_key(seed, j, i)).collect(),
        }
    }

    /// The verification keys of every validator, from the same seed: the roster.
    pub fn roster(n: usize, seed: &[u8; 32]) -> Roster {
        Roster::new(
            (0..n)
                .map(|i| sig::keygen(&setup_sig_seed(seed, i)).0)
                .collect(),
        )
    }

    pub fn keys(&self) -> ValidatorKeys {
        ValidatorKeys {
            index: self.index,
            sig_sk: sig::keygen(&self.sig_seed).1,
            out: self.pair_out.iter().map(|k| Ratchet::root(*k)).collect(),
            inn: self.pair_in.iter().map(|k| Ratchet::root(*k)).collect(),
        }
    }
}
